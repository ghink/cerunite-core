package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/service/installation"
	"github.com/spf13/cobra"
	"go.gh.ink/toolbox/data"
)

// buildVersion 保存发布工作流从 Git 标签传入的版本
var buildVersion string

// applicationVersion 返回发布标签或 Go 记录的模块版本
func applicationVersion() string {
	if buildVersion != "" {
		return buildVersion
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// newRootCommand 注册服务和维护命令，每条命令独立保存命令行选项的状态
func newRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:           "cerunite",
		Version:       applicationVersion(),
		Short:         "Run the identity provider or a maintenance command",
		Args:          noArguments,
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.SetOut(os.Stdout)
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrCLIUsage, err), "command.flags")
	})

	// 根命令和子命令共享设施配置，首次安装的参数由启动流程单独读取
	flags := config.Flags()
	root.PersistentFlags().AddFlagSet(flags)
	path := root.PersistentFlags().String("config", "", "YAML configuration file (CERUNITE_CONFIG or ./config.yaml if present)")
	registerInstallationFlags(root)
	source := func(defaults map[string]any) (*config.Config, error) { return config.Read(*path, flags, defaults) }
	load := func() error { return installation.Load(installOption(root, "setup-dir"), source) }
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		return runService(cmd, source)
	}

	// 维护命令单独注册，避免触发首次启动流程
	root.AddCommand(
		&cobra.Command{Use: "serve", Short: "Start the identity provider", Args: noArguments, RunE: root.RunE},
		&cobra.Command{
			Use: "migrate", Short: "Apply pending database migrations", Args: noArguments,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if err := withDatabase(load, migrateSchema); err != nil {
					return err
				}
				cmd.Println("Database migrations applied")
				return nil
			},
		},
		&cobra.Command{Use: "keygen [path]", Short: "Generate a signing key pair", RunE: runKeygen},
		newAdministratorCommand(load),
	)
	addLocalLabCommands(root, source)
	return root
}

// registerInstallationFlags 声明初始化选项，帮助信息中不显示环境变量里的密钥
func registerInstallationFlags(cmd *cobra.Command) {
	flags := cmd.PersistentFlags()
	flags.String("setup-dir", "data/installation", "Directory for the installation record and generated keys")
	flags.String("setup-admin-email", "", "Provision the first administrator with this email address")
	flags.String("setup-admin-password", "", "Initial administrator password")
	flags.String("setup-admin-password-file", "", "Read the initial administrator password from a secret file")
	flags.String("setup-admin-totp", "", "Base32 secret for the first administrator’s authenticator")
	flags.String("setup-admin-totp-file", "", "Read the first administrator’s Base32 authenticator secret from a file")
}

// installOption 按命令行参数、环境变量、编译时默认值的顺序取值
func installOption(cmd *cobra.Command, name string) string {
	flag := cmd.Root().PersistentFlags().Lookup(name)
	if !flag.Changed {
		if value, ok := os.LookupEnv(data.StrConcat("CERUNITE_", strings.ToUpper(strings.ReplaceAll(name, "-", "_")))); ok {
			return value
		}
	}
	return flag.Value.String()
}

// runService 确定安装状态后才开始处理账号请求和 OIDC 签发请求
func runService(cmd *cobra.Command, source installation.Source) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	options := installation.Options{Directory: installOption(cmd, "setup-dir"), Email: installOption(cmd, "setup-admin-email"),
		Password: installOption(cmd, "setup-admin-password"), PasswordFile: installOption(cmd, "setup-admin-password-file"),
		TOTP: installOption(cmd, "setup-admin-totp"), TOTPFile: installOption(cmd, "setup-admin-totp-file"), Output: cmd.OutOrStdout()}
	cfg, err := installation.Run(ctx, options, source)
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	if err != nil {
		return err
	}
	return withDatabase(func() error { return config.Activate(cfg) }, func() error { return serve(ctx) })
}

// noArguments 在读取配置之前拒绝未知命令和多余参数
func noArguments(_ *cobra.Command, args []string) error {
	if len(args) != 0 {
		return apperrors.ErrCLIUsage
	}
	return nil
}

// runKeygen 将签名密钥对写入指定路径，无需加载服务配置
func runKeygen(cmd *cobra.Command, args []string) error {
	path := "secrets/signing.pem"
	if len(args) > 1 || len(args) == 1 && args[0] == "" {
		return apperrors.ErrCLIUsage
	}
	if len(args) == 1 {
		path = args[0]
	}
	if err := security.GenerateSigningPair(path); err != nil {
		return err
	}
	cmd.Println("Signing key generated:", path)
	return nil
}

// newAdministratorCommand 注册授予和撤销管理员身份的命令
func newAdministratorCommand(load func() error) *cobra.Command {
	group := &cobra.Command{
		Use: "admin", Short: "Manage administrator access",
		RunE: func(*cobra.Command, []string) error { return apperrors.ErrCLIAdministratorUsage },
	}
	group.AddCommand(
		administratorAction(load, "grant", "Grant administrator access to an account", true),
		administratorAction(load, "revoke", "Revoke administrator access from an account", false),
	)
	return group
}

// administratorAction 注册一条管理员身份变更命令，并要求提供账号标识
func administratorAction(load func() error, name, description string, grant bool) *cobra.Command {
	return &cobra.Command{
		Use: data.StrConcat(name, " UID"), Short: description,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 || !security.ValidUID(args[0]) {
				return apperrors.ErrCLIAdministratorUsage
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return withDatabase(load, func() error { return manageAdministrator(cmd, args[0], grant) })
		},
	}
}

// manageAdministrator 使用当前数据库模式执行所请求的管理员身份变更
func manageAdministrator(cmd *cobra.Command, uid string, grant bool) error {
	if err := database.RequireCurrentSchema(database.E); err != nil {
		return apperrors.WithContext(err, "startup.schema")
	}
	if err := initialiseSecurity(); err != nil {
		return err
	}
	changed, err := admin.SetAdministratorAccess(cmd.Context(), database.E, uid, grant)
	if err != nil {
		return err
	}
	if changed {
		cmd.Printf("Administrator access %s: %s\n", cmd.Name(), uid)
	} else {
		cmd.Printf("Administrator access unchanged for %s\n", uid)
	}
	return nil
}
