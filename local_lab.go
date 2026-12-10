//go:build locallab

package main

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/installation"
	"git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"github.com/spf13/cobra"
	"xorm.io/xorm"
)

// prepareLocalLab 为实验室构建注册隔离的集成测试数据
func prepareLocalLab(ctx context.Context, engine *xorm.Engine) error {
	return oidc.InitLocalLab(ctx, engine)
}

// addLocalLabCommands 为本地联调工具提供登记网页应用的入口
func addLocalLabCommands(root *cobra.Command, source installation.Source) {
	root.AddCommand(&cobra.Command{
		Use: "lab-register-web client-id", Short: "Register the local integration web application",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 {
				return apperrors.ErrCLIUsage
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := source(nil)
			if err != nil {
				return err
			}
			if !cfg.Development || cfg.Database.Host != "127.0.0.1" {
				return apperrors.ErrLocalLabConfiguration
			}

			if err := cfg.ValidateInfrastructure(); err != nil {
				return err
			}
			db, err := database.Connect(cmd.Context(), cfg.Database)
			if err != nil {
				return err
			}
			defer db.Close()
			if err := database.RequireCurrentSchema(db); err != nil {
				return err
			}
			return oidc.RegisterLocalWebClient(cmd.Context(), db, args[0])
		},
	})
}
