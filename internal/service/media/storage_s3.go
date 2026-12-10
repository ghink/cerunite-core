package media

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/deliveryhttp"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// s3Store 在兼容 S3 的存储桶上执行签名对象操作
type s3Store struct {
	record connector.Record
	client *s3.Client
}

// openS3 使用有限制的请求和原始凭据配置选定的存储桶
func openS3(r connector.Record, secrets map[string]string) *s3Store {
	client := deliveryhttp.Client()
	client.Timeout = 30 * time.Second
	options := s3.Options{
		Region:           connector.String(r.Configuration, "region"),
		Credentials:      credentials.NewStaticCredentialsProvider(secrets["access_key"], secrets["secret_key"], secrets["session_token"]),
		HTTPClient:       client,
		RetryMaxAttempts: 1,
	}

	if v := connector.String(r.Configuration, "endpoint"); v != "" {
		options.BaseEndpoint = aws.String(v)
	}

	options.UsePathStyle, _ = r.Configuration["path_style"].(bool)
	return &s3Store{record: r, client: s3.New(options)}
}

// bucket 返回配置的桶名称
func (s *s3Store) bucket() *string {
	return aws.String(connector.String(s.record.Configuration, "bucket"))
}

// Create 仅当头像的 S3 对象键不存在时，才上传该头像
func (s *s3Store) Create(ctx context.Context, key string, data []byte) error {
	if !keyValid(key) {
		return apperrors.ErrAvatarStorageUnavailable
	}

	_, e := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        s.bucket(),
		Key:           aws.String(key),
		Body:          bytes.NewReader(data),
		ContentType:   aws.String("image/png"),
		CacheControl:  aws.String("public, max-age=300"),
		ContentLength: aws.Int64(int64(len(data))),
		IfNoneMatch:   aws.String("*"),
	})

	var response interface{ HTTPStatusCode() int }

	// 将对象存储返回的前置条件冲突转换成文件已存在，供调用方统一处理重试
	if errors.As(e, &response) && response.HTTPStatusCode() == http.StatusPreconditionFailed {
		return storageFailure(errors.Join(fs.ErrExist, e))
	}
	if e != nil {
		return storageFailure(e)
	}

	return nil
}

// Delete 从存储桶中移除头像对象
func (s *s3Store) Delete(ctx context.Context, key string) error {
	if !keyValid(key) {
		return apperrors.ErrAvatarStorageUnavailable
	}

	if _, e := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: s.bucket(), Key: aws.String(key)}); e != nil {
		return storageFailure(e)
	}

	return nil
}

// Fetch 返回公共地址或对象的可下载五分钟文件
func (s *s3Store) Fetch(ctx context.Context, key string) (Download, error) {
	if !keyValid(key) {
		return Download{}, apperrors.ErrAvatarStorageUnavailable
	}

	if publicAccess(s.record) {
		return publicDownload(s.record, key)
	}

	out, e := s3.NewPresignClient(s.client).PresignGetObject(
		ctx, &s3.GetObjectInput{Bucket: s.bucket(), Key: aws.String(key)}, s3.WithPresignExpires(5*time.Minute),
	)

	if e != nil {
		return Download{}, storageFailure(e)
	}

	return Download{Redirect: out.URL}, nil
}

// Close 没有资源可供桶客户端释放
func (s *s3Store) Close() error { return nil }
