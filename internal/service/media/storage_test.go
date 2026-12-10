package media

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"hash/crc64"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	cos "github.com/tencentyun/cos-go-sdk-v5"
	"go.gh.ink/toolbox/data"
)

// transportFunc 将函数适配到 HTTP 传输层
type transportFunc func(*http.Request) (*http.Response, error)

// RoundTrip 提供配置的隔离 HTTP 传输响应
func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// bucketFixture 描述一个私有桶连接器及其凭据和对象键
type bucketFixture struct {
	record  connector.Record
	secrets map[string]string
	key     string
	puts    int
	deletes int
	exists  bool
}

// newBucketFixture 签署给定类型的私有桶连接器
func newBucketFixture(t *testing.T, kind string) *bucketFixture {
	t.Helper()
	if e := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 2); e != nil {
		t.Fatal(e)
	}
	settings := map[string]any{
		"region": "ap-shanghai", "bucket": "avatars-1250000000", "access": "private", "download_domain": "https://avatars.example.com",
	}
	fixture := &bucketFixture{
		record: connector.Record{ID: security.UID(), Kind: kind, Capability: "avatar", Configuration: settings},
		secrets: map[string]string{
			"access_key": "access-id", "secret_id": "access-id", "secret_key": "secret-never-in-url", "session_token": "session-token",
		},
	}
	fixture.key = data.StrConcat(fixture.record.ID, "/", security.UID(), ".png")

	if e := fixture.record.Seal(fixture.secrets); e != nil {
		t.Fatal(e)
	}
	return fixture
}

// transport 记录上传和删除操作，并验证上传操作是否经过签名和确认
func (f *bucketFixture) transport(t *testing.T) http.RoundTripper {
	checksum := strconv.FormatUint(crc64.Checksum([]byte("normalised-image"), crc64.MakeTable(crc64.ECMA)), 10)
	return transportFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == "PUT" {
			f.puts++
			if req.Header.Get("Authorization") == "" || req.Header.Get("Content-Type") != "image/png" {
				t.Error("unsigned upload or wrong MIME type")
			}
			raw, _ := io.ReadAll(req.Body)
			if !strings.Contains(string(raw), "normalised-image") {
				t.Error("bad object body")
			}

			if f.record.Kind == "s3" && req.Header.Get("If-None-Match") != "*" ||
				f.record.Kind == "cos" && req.Header.Get("X-Cos-Forbid-Overwrite") != "true" {
				t.Error("upload omitted its create-only precondition")
			}
			if f.exists {
				return f.collision(req), nil
			}
		}
		if req.Method == "DELETE" {
			f.deletes++
		}
		header := http.Header{"X-Cos-Hash-Crc64ecma": []string{checksum}}
		return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})
}

// collision 返回现有对象所选存储桶的文档化响应
func (f *bucketFixture) collision(req *http.Request) *http.Response {
	status, code := http.StatusPreconditionFailed, "PreconditionFailed"
	if f.record.Kind == "cos" {
		status, code = http.StatusConflict, "FileAlreadyExists"
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/xml"}},
		Body: io.NopCloser(strings.NewReader(data.StrConcat("<Error><Code>", code, "</Code></Error>"))), Request: req}
}

// isolate 用传输层替换已打开的桶存储的网络客户端
func (f *bucketFixture) isolate(t *testing.T, storage Storage) {
	t.Helper()
	switch store := storage.(type) {
	case *s3Store:
		store.client = s3.New(s3.Options{
			Region:           "us-east-1",
			Credentials:      credentials.NewStaticCredentialsProvider("access-id", "secret-never-in-url", "session-token"),
			HTTPClient:       &http.Client{Transport: f.transport(t)},
			RetryMaxAttempts: 1,
			BaseEndpoint:     aws.String("https://storage.example.com"),
		})
	case *cosStore:
		base, _ := url.Parse("https://avatars-1250000000.cos.ap-shanghai.myqcloud.com")
		signing := &cos.AuthorizationTransport{
			SecretID: "access-id", SecretKey: "secret-never-in-url", SessionToken: "session-token", Transport: f.transport(t),
		}
		store.client = cos.NewClient(&cos.BaseURL{BucketURL: base}, &http.Client{Timeout: time.Second, Transport: signing})
	default:
		t.Fatalf("unexpected storage driver %T", storage)
	}
}

// checkSignedDownload 验证一个私有下载是否是一个有界签名地址，且不包含秘密信息
func (f *bucketFixture) checkSignedDownload(t *testing.T, download Download) {
	t.Helper()
	u, e := url.Parse(download.Redirect)
	if e != nil || u.Scheme != "https" || strings.Contains(download.Redirect, f.secrets["secret_key"]) || !strings.Contains(u.Path, f.key) {
		t.Fatal("invalid signed GET")
	}
	if download.Body != nil {
		t.Fatal("bucket download carried server-delivered bytes")
	}

	query := u.Query()
	if f.record.Kind == "s3" {
		if query.Get("X-Amz-Expires") != "300" || query.Get("X-Amz-Signature") == "" || query.Get("X-Amz-Security-Token") != "session-token" {
			t.Fatal("unsigned or overlong S3 access")
		}
		return
	}
	if u.Host != "avatars.example.com" || query.Get("q-signature") == "" || query.Get("x-cos-security-token") != "session-token" {
		t.Fatal("unsigned COS access")
	}
}

// TestCloudStorageSigningAndDirectDownloads 验证云存储签名和直接下载功能
func TestCloudStorageSigningAndDirectDownloads(t *testing.T) {
	for _, kind := range []string{"s3", "cos"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newBucketFixture(t, kind)
			storage, e := Open(fixture.record)
			if e != nil {
				t.Fatal(e)
			}
			defer storage.Close()
			signed, e := storage.Fetch(context.Background(), fixture.key)
			if e != nil {
				t.Fatal(e)
			}
			fixture.checkSignedDownload(t, signed)

			// 通过传输层上传并删除一个对象
			fixture.isolate(t, storage)
			if e = storage.Create(context.Background(), fixture.key, []byte("normalised-image")); e != nil {
				t.Fatal(e)
			}
			fixture.exists = true
			if err := storage.Create(t.Context(), fixture.key, []byte("normalised-image")); !errors.Is(err, fs.ErrExist) {
				t.Fatal("existing object was not reported as a conflict", err)
			}
			if e = storage.Delete(context.Background(), fixture.key); e != nil {
				t.Fatal(e)
			}
			if fixture.puts != 2 || fixture.deletes != 1 {
				t.Fatal("storage operations not performed")
			}

			// 通过配置的基础地址提供公共桶服务
			fixture.record.Configuration["access"] = "public"
			fixture.record.Configuration["public_base_url"] = "https://cdn.example.com/avatars"
			public, e := Open(fixture.record)
			if e != nil {
				t.Fatal(e)
			}
			direct, e := public.Fetch(context.Background(), fixture.key)
			if e != nil || direct.Redirect != data.StrConcat("https://cdn.example.com/avatars/", fixture.key) || direct.Body != nil {
				t.Fatal("CDN download is not direct")
			}
			if _, e = public.Fetch(context.Background(), data.StrConcat("../", fixture.key)); !errors.Is(e, apperrors.ErrAvatarStorageUnavailable) {
				t.Fatal("unsafe object key accepted for download")
			}
		})
	}
}

// TestObjectConflictDiscardsPendingReservation 验证清理操作无法排队删除现有对象
func TestObjectConflictDiscardsPendingReservation(t *testing.T) {
	previous := database.E
	t.Cleanup(func() { database.E = previous })
	var executed string
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{Exec: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
		executed = query
		return driver.RowsAffected(1), nil
	}})
	releaseReservation(t.Context(), database.E, &Asset{ID: "pending"}, storageFailure(fs.ErrExist))
	if !strings.HasPrefix(executed, `DELETE FROM "media_assets"`) || !strings.Contains(executed, "id=$1 AND state='pending'") {
		t.Fatal("object conflict left a reservation eligible for object deletion")
	}
}

// TestLocalStoragePreservesFailure 验证文件系统操作在存储分类中的持续性
func TestLocalStoragePreservesFailure(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := &local{root: root}
	defer store.Close()
	_, err = store.Fetch(context.Background(), "abc123456789/xyz123456789.png")
	var typed *os.PathError
	if !errors.Is(err, os.ErrNotExist) || !errors.Is(err, apperrors.ErrAvatarStorageUnavailable) || !errors.As(err, &typed) {
		t.Fatal("filesystem failure lost its classification or cause", err)
	}
	if err.Error() != apperrors.ErrAvatarStorageUnavailable.Error() {
		t.Fatal("filesystem details escaped the stable failure message")
	}
}

// TestLocalStorageServesRepeatedOperationsUntilClosed 验证一个已打开的商店支持多次调用，并且需要明确关闭
func TestLocalStorageServesRepeatedOperationsUntilClosed(t *testing.T) {
	if e := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 2); e != nil {
		t.Fatal(e)
	}
	loadMediaConfig(t, t.TempDir())
	record := connector.Record{ID: security.UID(), Kind: "local", Capability: "avatar", Configuration: map[string]any{}}
	if e := record.Seal(map[string]string{}); e != nil {
		t.Fatal(e)
	}
	store, e := Open(record)
	if e != nil {
		t.Fatal(e)
	}
	key := data.StrConcat(record.ID, "/", security.UID(), ".png")

	// 编写、阅读、删除并再次阅读同一打开的存储
	if e = store.Create(context.Background(), key, []byte("image")); e != nil {
		t.Fatal(e)
	}
	download, e := store.Fetch(context.Background(), key)
	if e != nil || string(download.Body) != "image" || download.Redirect != "" {
		t.Fatal("stored image was not returned as server-delivered bytes", e)
	}
	if e = store.Delete(context.Background(), key); e != nil {
		t.Fatal("removal after earlier operations failed", e)
	}
	if _, e = store.Fetch(context.Background(), key); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("removed image is still readable", e)
	}

	// 仅释放根一次
	if e = store.Close(); e != nil {
		t.Fatal(e)
	}
	if e = store.Create(context.Background(), key, []byte("image")); e == nil {
		t.Fatal("closed store accepted a write")
	}
}
