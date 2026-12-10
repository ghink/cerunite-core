package admin

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/xorm"
)

// ReadClient 返回应用设置和集成信息
func ReadClient(ctx context.Context, engine *xorm.Engine, id string) (ApplicationView, error) {
	var client model.Client
	tx := engine.Context(ctx)
	defer tx.Close()
	found, err := tx.Where("id=? AND dynamic=false", id).Get(&client)
	if err != nil {
		return ApplicationView{}, resourceFailure(err, "admin.application.read", id)
	}
	if !found {
		return ApplicationView{}, apperrors.ErrResourceNotFound
	}
	return applicationView(client), nil
}
