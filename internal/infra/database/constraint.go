package database

import (
	"errors"

	"github.com/lib/pq"
)

// UniqueViolation 返回由错误引发的 PostgreSQL 唯一性约束
func UniqueViolation(err error) (constraint string, ok bool) {
	var failure *pq.Error
	if !errors.As(err, &failure) || failure.Code != "23505" {
		return "", false
	}
	return failure.Constraint, true
}
