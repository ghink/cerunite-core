package model

import "time"

// ObserveDatabaseTime 将浏览器会话权限锚定到数据库
func (s *Session) ObserveDatabaseTime(now time.Time) {
	s.databaseTime = now
	s.observedTime = time.Now()
}

// AuthorityTime 使用本地单调经过时间推进采样数据库时钟
func (s *Session) AuthorityTime() time.Time {
	if s.databaseTime.IsZero() {
		return time.Now()
	}
	return s.databaseTime.Add(time.Since(s.observedTime))
}
