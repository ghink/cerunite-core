package testutil

// Must 返回一个测试数据值，或在出现意外错误时失败设置
func Must[T any](value T, err error) T {
	return mustFixtureValue(value, err)
}

// mustFixtureValue 如果测试数据无法构建，则中止相关测试
func mustFixtureValue[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}
