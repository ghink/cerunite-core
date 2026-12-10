package media

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/deliveryhttp"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"

	cos "github.com/tencentyun/cos-go-sdk-v5"
	"go.gh.ink/toolbox/data"
)

// cosStore 对腾讯云 COS 存储桶中的对象执行已签名的操作
type cosStore struct {
	record  connector.Record
	client  *cos.Client
	secrets map[string]string
}

// openCOS 配置选定的 COS 存储桶及其签名传输层
func openCOS(r connector.Record, secrets map[string]string) *cosStore {
	origin := data.StrConcat("https://", connector.String(r.Configuration, "bucket"), ".cos.", connector.String(r.Configuration, "region"), ".myqcloud.com")
	base, _ := url.Parse(origin)
	client := deliveryhttp.Client()
	client.Timeout = 30 * time.Second
	client.Transport = &cos.AuthorizationTransport{
		SecretID:     secrets["secret_id"],
		SecretKey:    secrets["secret_key"],
		SessionToken: secrets["session_token"],
		Transport:    client.Transport,
	}
	return &cosStore{record: r, client: cos.NewClient(&cos.BaseURL{BucketURL: base}, client), secrets: secrets}
}

// Create 使用不覆盖选项将头像上传到 COS
func (s *cosStore) Create(ctx context.Context, key string, data []byte) error {
	if !keyValid(key) {
		return apperrors.ErrAvatarStorageUnavailable
	}

	options := make(http.Header)
	options.Set("x-cos-forbid-overwrite", "true")
	headers := &cos.ObjectPutHeaderOptions{ContentType: "image/png", CacheControl: "public, max-age=300", XOptionHeader: &options}
	resp, e := s.client.Object.Put(ctx, key, bytes.NewReader(data), &cos.ObjectPutOptions{ObjectPutHeaderOptions: headers})
	closeCOS(resp)

	var response *cos.ErrorResponse
	if errors.As(e, &response) && response.Code == "FileAlreadyExists" {
		return storageFailure(errors.Join(fs.ErrExist, e))
	}
	if e != nil {
		return storageFailure(e)
	}

	return nil
}

// Delete 从存储桶中移除头像对象
func (s *cosStore) Delete(ctx context.Context, key string) error {
	if !keyValid(key) {
		return apperrors.ErrAvatarStorageUnavailable
	}

	resp, e := s.client.Object.Delete(ctx, key)
	closeCOS(resp)

	if e != nil {
		return storageFailure(e)
	}

	return nil
}

// closeCOS 在操作完成后关闭 COS 响应体
func closeCOS(resp *cos.Response) {
	if resp != nil && resp.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}

// Fetch 返回公共地址或对象的可下载五分钟文件
func (s *cosStore) Fetch(ctx context.Context, key string) (Download, error) {
	if !keyValid(key) {
		return Download{}, apperrors.ErrAvatarStorageUnavailable
	}

	if publicAccess(s.record) {
		return publicDownload(s.record, key)
	}

	return s.signedDownload(ctx, key)
}

// signedDownload 使用可选的域名和会话令牌，执行一次五分钟的下载操作
func (s *cosStore) signedDownload(ctx context.Context, key string) (Download, error) {
	client := s.client

	if domain := connector.String(s.record.Configuration, "download_domain"); domain != "" {
		u, _ := url.Parse(domain)
		client = cos.NewClient(&cos.BaseURL{BucketURL: u}, &http.Client{})
	}

	query := url.Values{}

	// 使用临时云凭据时，将会话令牌一并带入下载地址的签名
	if token := s.secrets["session_token"]; token != "" {
		query.Set("x-cos-security-token", token)
	}

	out, e := client.Object.GetPresignedURL(
		ctx, http.MethodGet, key, s.secrets["secret_id"], s.secrets["secret_key"], 5*time.Minute,
		&cos.PresignedURLOptions{Query: &query},
	)

	if e != nil {
		return Download{}, storageFailure(e)
	}

	return Download{Redirect: out.String()}, nil
}

// Close 没有资源可供桶客户端释放
func (s *cosStore) Close() error { return nil }
