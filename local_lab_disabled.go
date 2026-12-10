//go:build !locallab

package main

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/service/installation"
	"github.com/spf13/cobra"
	"xorm.io/xorm"
)

// prepareLocalLab 保留常规签发方的平台提供方配置
func prepareLocalLab(context.Context, *xorm.Engine) error { return nil }

// addLocalLabCommands 仅在联调构建中注册测试应用维护命令
func addLocalLabCommands(*cobra.Command, installation.Source) {}
