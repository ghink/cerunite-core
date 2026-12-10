package media

import (
	"os"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/xorm"
)

// Asset 跟踪头像对象在其上传和清理生命周期中的状态
type Asset struct {
	// ID 标识存储的头像资源
	ID string `xorm:"pk 'id'"`
	// UserID 在拥有账号存在时进行识别
	UserID *string `xorm:"uuid 'user_id'"`
	// ConnectorID 选择包含该对象的存储连接器
	ConnectorID string `xorm:"'connector_id'"`
	// ObjectKey 在连接器存储中定位图像
	ObjectKey string `xorm:"'object_key'"`
	// URL 包含公共头像资源地址
	URL string `xorm:"'url'"`
	// State 追踪上传是否处于待处理、活跃或已退役状态
	State string
	// CreatedAt 记录上传时被预留的情况
	CreatedAt time.Time
	// RetiredAt 记录对象何时具备延迟清理的资格
	RetiredAt *time.Time
}

// TableName 返回数据库表名
func (Asset) TableName() string { return "media_assets" }

// RequireActiveAvatar 锁定账号中可用的头像，以便进行个人资料更新
func RequireActiveAvatar(tx *xorm.Session, userID, address string) error {
	var id string
	const query = "SELECT id FROM media_assets WHERE url=? AND user_id=? AND state='active' FOR SHARE"
	found, err := tx.SQL(query, address, userID).Get(&id)
	if err != nil {
		return database.QueryFailure(err, "media.avatar.profile")
	}
	if !found {
		return apperrors.WithContext(apperrors.ErrAvatarURLInvalid, "media.avatar.profile")
	}
	return nil
}

// Init 创建并检查配置好的本地头像存储目录
func Init() error {
	directory := config.Get().Media.Directory

	if directory == "" {
		return apperrors.ErrMediaDirectoryRequired
	}

	if e := os.MkdirAll(directory, 0700); e != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrMediaDirectoryCreate, e), "media.initialise")
	}

	root, e := os.OpenRoot(directory)

	if e != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrMediaDirectoryOpen, e), "media.initialise")
	}

	return root.Close()
}
