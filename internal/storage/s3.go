package storage

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type S3 struct { client *minio.Client; bucket string }

func NewS3(endpoint, accessKey, secretKey, bucket, region string, useSSL bool) (*S3, error) {
	client, err := minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(accessKey, secretKey, ""), Secure: useSSL, Region: region})
	if err != nil { return nil, fmt.Errorf("configure object storage: %w", err) }
	return &S3{client: client, bucket: bucket}, nil
}

func (s *S3) EnsureBucket(ctx context.Context, region string) error {
	exists, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil { return fmt.Errorf("check storage bucket: %w", err) }
	if exists { return nil }
	if err := s.client.MakeBucket(ctx, s.bucket, minio.MakeBucketOptions{Region: region}); err != nil { return fmt.Errorf("create storage bucket: %w", err) }
	return nil
}
func (s *S3) PresignUpload(ctx context.Context,key,contentType string,expectedBytes int64,expiry time.Duration)(*url.URL,map[string]string,error) {
	policy:=minio.NewPostPolicy()
	if err:=policy.SetBucket(s.bucket);err!=nil{return nil,nil,err}
	if err:=policy.SetKey(key);err!=nil{return nil,nil,err}
	if err:=policy.SetContentLengthRange(expectedBytes,expectedBytes);err!=nil{return nil,nil,err}
	if err:=policy.SetContentType(contentType);err!=nil{return nil,nil,err}
	if err:=policy.SetExpires(time.Now().Add(expiry));err!=nil{return nil,nil,err}
	u,fields,err:=s.client.PresignedPostPolicy(ctx,policy)
	if err!=nil{return nil,nil,fmt.Errorf("create upload policy: %w",err)}
	return u,fields,nil
}
func (s *S3) PresignGet(ctx context.Context, key, filename string, expiry time.Duration) (*url.URL, error) {
	params := make(url.Values)
	params.Set("response-content-disposition", `attachment; filename="`+filename+`"`)
	params.Set("response-cache-control", "private, no-store")
	u, err := s.client.PresignedGetObject(ctx, s.bucket, key, expiry, params)
	if err != nil { return nil, fmt.Errorf("create download URL: %w", err) }
	return u, nil
}
func (s *S3) Stat(ctx context.Context, key string) (minio.ObjectInfo, error) {
	return s.client.StatObject(ctx, s.bucket, key, minio.StatObjectOptions{})
}
func (s *S3) Open(ctx context.Context, key string) (*minio.Object, error) {
	return s.client.GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
}
func (s *S3) Snapshot(ctx context.Context, sourceKey, snapshotKey string) error {
	_, err := s.client.CopyObject(ctx,minio.CopyDestOptions{Bucket:s.bucket,Object:snapshotKey},minio.CopySrcOptions{Bucket:s.bucket,Object:sourceKey})
	if err != nil { return fmt.Errorf("snapshot upload for scanning: %w",err) }
	return nil
}

func (s *S3) Promote(ctx context.Context, sourceKey, destinationKey string) error {
	_, err := s.client.CopyObject(ctx, minio.CopyDestOptions{Bucket:s.bucket,Object:destinationKey}, minio.CopySrcOptions{Bucket:s.bucket,Object:sourceKey})
	if err != nil { return fmt.Errorf("promote scanned object: %w",err) }
	if err := s.client.RemoveObject(ctx,s.bucket,sourceKey,minio.RemoveObjectOptions{}); err != nil {
		_ = s.client.RemoveObject(ctx,s.bucket,destinationKey,minio.RemoveObjectOptions{})
		return fmt.Errorf("remove quarantine object: %w",err)
	}
	return nil
}

func (s *S3) Delete(ctx context.Context, key string) error {
	return s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{})
}
