package model

import "testing"

// TestOffsetCountsTheRecordsBeforeThePage 验证第一页和后续页面
func TestOffsetCountsTheRecordsBeforeThePage(t *testing.T) {
	if (Page{Number: 1, Size: 50}).Offset() != 0 || (Page{Number: 4, Size: 20}).Offset() != 60 {
		t.Fatal("page offset does not count the preceding records")
	}
}
