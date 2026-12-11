package connector

import (
	"reflect"
	"slices"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// destinationRule 指定选择目标以及传输给该目标的凭据的设置
type destinationRule struct {
	settings    []string
	credentials []string
}

// destinationRules 列出每个驱动程序传输的凭据列表
var destinationRules = map[string]destinationRule{
	"smtp": {settings: []string{"host", "port"}, credentials: []string{"password"}},
	"sms":  {settings: []string{"endpoint"}, credentials: []string{"authentication_header"}},
	"s3":   {settings: []string{"endpoint"}, credentials: []string{"access_key", "session_token"}},
}

// markDestinations 标记选择存储凭据的地点以及发送到该地点的凭据的设置
func markDestinations(drivers []Driver) []Driver {
	for _, driver := range drivers {
		rule := destinationRules[driver.Kind]
		for index := range driver.Fields {
			driver.Fields[index].Destination = slices.Contains(rule.settings, driver.Fields[index].Key)
			driver.Fields[index].Transmitted = slices.Contains(rule.credentials, driver.Fields[index].Key)
		}
	}
	return drivers
}

// DestinationChanged 报告编辑是否移动了接收驾驶员传输凭据的地址
func DestinationChanged(kind string, before, after map[string]any) bool {
	for _, key := range destinationRules[kind].settings {
		if !reflect.DeepEqual(before[key], after[key]) {
			return true
		}
	}
	return false
}

// RequireResubmittedCredentials 拒绝可能重新使用已存储传输凭据的目的地变更
func RequireResubmittedCredentials(kind string, before, after map[string]any, stored, submitted map[string]string) error {
	if !DestinationChanged(kind, before, after) {
		return nil
	}

	for _, key := range destinationRules[kind].credentials {
		if _, resubmitted := submitted[key]; stored[key] != "" && !resubmitted {
			failure := apperrors.WithContext(apperrors.ErrConnectorCredentialsRequired, "connector.destination")
			return apperrors.WithResourceID(failure, key)
		}
	}
	return nil
}
