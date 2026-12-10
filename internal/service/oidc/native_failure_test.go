package oidc

import (
	"context"
	"database/sql/driver"
	"errors"
	"net/http"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
	"github.com/lib/pq"
	"github.com/lib/pq/pqerror"
)

// TestStorageHealthWithoutCache 在缓存配置完成之前先检查准备情况
func TestStorageHealthWithoutCache(t *testing.T) {
	engine := testutil.SQLEngine(t, testutil.SQLFixture{})
	ctx := cache.WithStore(database.WithEngine(t.Context(), engine), cache.Store{})
	if err := new(Storage).Health(ctx); !errors.Is(err, apperrors.ErrCacheUnavailable) {
		t.Fatal("missing cache was not reported as unavailable", err)
	}
}

// TestNativeGrantLockFailure 在轮询或关联账号时保留数据库失败记录
func TestNativeGrantLockFailure(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "private database diagnostic"}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
	})
	ctx := database.WithEngine(t.Context(), engine)
	proof := model.NewAuthenticationProof(model.FactorPassword)
	request := &Request{Proof: proof, Complete: true, Subject: "fixture", codeFamily: "family"}
	_, poll := consumeNativeResult(ctx, &nativeRequest{}, request)
	flow := nativeAssociationFlow{user: &model.User{ID: "fixture"}}
	associate := flow.commit(ctx)
	for _, err := range []error{poll, associate} {
		if !errors.Is(err, cause) || !apperrors.ServerFailure(err) || errors.Is(err, apperrors.ErrNativeLoginExpired) {
			t.Fatal("native grant failure lost its storage cause", err)
		}
	}
}

// TestNativeAssociationLookupFailure 在加载待处理的关联时保留数据库的原因
func TestNativeAssociationLookupFailure(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "private database diagnostic"}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
	})
	ctx := database.WithEngine(t.Context(), engine)
	_, err := nativeAssociationUser(ctx, &nativeAssociation{UserID: "fixture"})
	var operation *apperrors.ContextError
	if !errors.Is(err, cause) || !errors.Is(err, apperrors.ErrDatabaseUnavailable) || !errors.As(err, &operation) ||
		operation.Operation != "oidc.native.association.user" || httpfault.Describe(err).Status != http.StatusServiceUnavailable {
		t.Fatal("association lookup lost its database failure", err)
	}
}

// TestNativeSilentDatabaseFailure 保留驱动程序分类和失败的操作
func TestNativeSilentDatabaseFailure(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		code   pqerror.Code
		fault  error
		status int
	}{
		{"connection lost", "08006", apperrors.ErrDatabaseUnavailable, http.StatusServiceUnavailable},
		{"invalid database statement", "42703", apperrors.ErrDatabaseFailure, http.StatusInternalServerError},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			cause := &pq.Error{Code: scenario.code, Message: "private database diagnostic"}
			engine := testutil.SQLEngine(t, testutil.SQLFixture{
				// 通过加密的数据库驱动程序解锁账号失败
				Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
			})

			ctx := database.WithEngine(t.Context(), engine)
			err := tryNativeSilent(ctx, nil, nil, &miniIdentity{UserID: "fixture"}, nativeflow.Peer{})
			var operation *apperrors.ContextError
			if !errors.Is(err, scenario.fault) || !errors.Is(err, cause) || !errors.As(err, &operation) ||
				operation.Operation != "oidc.native.silent.user" || httpfault.Describe(err).Status != scenario.status || strings.Contains(err.Error(), "private") {
				t.Fatal("native account lock lost its database classification or context", err)
			}
		})
	}
}
