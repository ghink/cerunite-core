package handler

import (
	"sync"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testAccountDeletion 执行已审核的账号删除生命周期
func testAccountDeletion(t *testing.T, app *fiber.App) {
	fixture := newDeletionFixture(t, app)
	fixture.verifySubmission()
	fixture.verifyReviewAuthority()
	fixture.verifyConcurrentDecision()
	fixture.verifyDeletionOutcome()
	fixture.verifyHistory()
	fixture.verifyAdministratorApplications()
}

// verifySubmission 验证删除请求权限、确认、幂等性以及待审核数据
func (fixture *deletionFixture) verifySubmission() {
	t := fixture.t
	t.Helper()
	fixture.send("GET", "/account/deletion-request", nil, deletionBrowser{}, 401)
	fixture.send("GET", "/admin/deletion-requests", nil, fixture.user, 401)
	fixture.send("GET", "/admin/deletion-requests?status=invalid", nil, fixture.reviewer, 400)
	data, _ := fixture.send("GET", "/account/deletion-request", nil, fixture.user, 200)

	if data["request"] != nil {
		t.Fatal("unexpected deletion request")
	}

	noCSRF := fixture.user
	noCSRF.csrf = ""
	fixture.send("POST", "/account/deletion-request", map[string]any{"confirm_uid": fixture.user.user.UID}, noCSRF, 403)
	fixture.send("POST", "/account/deletion-request", map[string]any{"confirm_uid": fixture.other.user.UID}, fixture.user, 400)
	fixture.send("DELETE", "/account/profile", map[string]any{"confirm_uid": fixture.user.user.UID}, fixture.user, 404)
	fixture.id = fixture.apply(fixture.user)

	if again := fixture.apply(fixture.user); again != fixture.id {
		t.Fatal("duplicate pending request")
	}

	fixture.send("GET", "/auth/session", nil, fixture.user, 200)
	list, _ := fixture.send("GET", "/admin/deletion-requests?status=pending", nil, fixture.reviewer, 200)

	if list["total"] != float64(1) {
		t.Fatalf("pending request absent: %v", list)
	}

	item := list["items"].([]any)[0].(map[string]any)

	if item["id"] != fixture.id || item["display_name"] != "Deletion test" || item["user_exists"] != true || item["user_id"] != nil {
		t.Fatalf("incorrect review DTO: %v", item)
	}
	empty, _ := fixture.send("GET", "/admin/deletion-requests?status=pending&page=2", nil, fixture.reviewer, 200)
	if empty["total"] != float64(1) || len(empty["items"].([]any)) != 0 {
		t.Fatal("the empty page lost its filtered total", empty)
	}
}

// verifyReviewAuthority 验证请求的所有权、撤销、拒绝以及当前审核者的身份验证
func (fixture *deletionFixture) verifyReviewAuthority() {
	t := fixture.t
	t.Helper()
	fixture.send("POST", deletionWithdrawPath(fixture.id), nil, fixture.other, 404)
	fixture.send("POST", deletionReviewPath(fixture.other.user.UID, fixture.id), fixture.approve, fixture.reviewer, 400)
	fixture.send(
		"POST",
		deletionReviewPath(fixture.other.user.UID, fixture.id),
		map[string]any{"decision": "reject", "reason": "No matching user"},
		fixture.reviewer,
		404,
	)
	fixture.send("POST", deletionReviewPath(fixture.user.user.UID, fixture.id), map[string]any{"decision": "reject", "reason": " "}, fixture.reviewer, 400)
	fixture.send("DELETE", data.StrConcat("/admin/users/", fixture.user.user.UID), map[string]any{"confirm_uid": fixture.user.user.UID}, fixture.reviewer, 409)
	fixture.send("POST", deletionWithdrawPath(fixture.id), nil, fixture.user, 200)
	fixture.send("POST", deletionReviewPath(fixture.user.user.UID, fixture.id), fixture.approve, fixture.reviewer, 409)

	// 新的应用必须保留其自身的拒绝记录和审核者身份
	fixture.id = fixture.apply(fixture.user)
	fixture.send(
		"POST",
		deletionReviewPath(fixture.user.user.UID, fixture.id),
		map[string]any{"decision": "reject", "reason": "Please contact support to confirm the request."},
		fixture.reviewer,
		200,
	)
	data, _ := fixture.send("GET", "/account/deletion-request", nil, fixture.user, 200)

	if record := data["request"].(map[string]any); record["status"] != "rejected" || record["rejection_reason"] == "" ||
		record["reviewer_uid"] != fixture.reviewer.user.UID {
		t.Fatal("decision not visible to user", record)
	}

	fixture.send("GET", "/auth/session", nil, fixture.user, 200)
	fixture.send("POST", deletionReviewPath(fixture.user.user.UID, fixture.id), fixture.approve, fixture.reviewer, 409)
	fixture.id = fixture.apply(fixture.user)

	if _, err := database.E.Exec("UPDATE sessions SET auth_time=now()-interval '1 hour' WHERE id=?", fixture.reviewer.session.ID); err != nil {
		t.Fatal(err)
	}

	fixture.send("POST", deletionReviewPath(fixture.user.user.UID, fixture.id), fixture.approve, fixture.reviewer, 403)

	if _, err := database.E.Exec("UPDATE sessions SET auth_time=now() WHERE id=?", fixture.reviewer.session.ID); err != nil {
		t.Fatal(err)
	}
}

// verifyConcurrentDecision 验证竞争决策，只允许一个获胜者，并且不能恢复旧的请求
func (fixture *deletionFixture) verifyConcurrentDecision() {
	t := fixture.t
	t.Helper()
	// 在检查陈旧请求隔离之前，先验证审核
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan int, 2)
	wg.Add(2)

	go func() {
		defer wg.Done()
		<-start
		_, status := fixture.send("POST", deletionWithdrawPath(fixture.id), nil, fixture.user, -1)
		results <- status
	}()

	go func() {
		defer wg.Done()
		<-start
		_, status := fixture.send("POST", deletionReviewPath(fixture.user.user.UID, fixture.id), fixture.approve, fixture.reviewer, -1)
		results <- status
	}()

	close(start)
	wg.Wait()
	close(results)
	wins := 0

	for status := range results {
		if status == 200 {
			wins++
		} else if status != 400 && status != 401 && status != 409 {
			t.Errorf("unexpected racing result: %d", status)
		}
	}

	if wins != 1 {
		t.Fatal("review and withdrawal both succeeded or failed")
	}

	var request model.AccountDeletionRequest

	if _, err := database.E.ID(fixture.id).Get(&request); err != nil {
		t.Fatal(err)
	}

	if request.Status == "withdrawn" {
		old := fixture.id
		fixture.id = fixture.apply(fixture.user)
		fixture.send("POST", deletionReviewPath(fixture.user.user.UID, old), fixture.approve, fixture.reviewer, 409)
		fixture.send("POST", deletionReviewPath(fixture.user.user.UID, fixture.id), fixture.approve, fixture.reviewer, 200)
	}
}

// verifyDeletionOutcome 检查保留的批准历史记录，并精确移除账号和会话
func (fixture *deletionFixture) verifyDeletionOutcome() {
	t := fixture.t
	t.Helper()
	request := model.AccountDeletionRequest{}

	if found, err := database.E.ID(fixture.id).Get(&request); err != nil || !found || request.Status != "approved" || request.UserID != nil {
		t.Fatal("approved history not retained after deletion", request, err)
	}

	if n, err := database.E.ID(fixture.user.user.ID).Count(new(model.User)); err != nil || n != 0 {
		t.Fatal("approved account retained", err)
	}

	if n, err := database.E.Where("user_id=?", fixture.user.user.ID).Count(new(model.Session)); err != nil || n != 0 {
		t.Fatal("approved sessions retained", err)
	}

	if n, err := database.E.Where("target=? AND event='account.deleted'", fixture.user.user.UID).Count(new(model.Audit)); err != nil || n != 1 {
		t.Fatal("deletion was not exactly once", n, err)
	}

	fixture.send("GET", "/auth/session", nil, fixture.user, 401)
	fixture.send("POST", deletionReviewPath(fixture.user.user.UID, fixture.id), fixture.approve, fixture.reviewer, 404)
}

// verifyHistory 检查审核历史记录时，仍然会序列化被删除的用户，并过滤掉被拒绝的结果
func (fixture *deletionFixture) verifyHistory() {
	t := fixture.t
	t.Helper()
	// 验证历史列表可返回已删除用户的记录，并按审核结果筛选
	list, _ := fixture.send("GET", "/admin/deletion-requests?status=", nil, fixture.reviewer, 200)
	foundApproved := false

	for _, value := range list["items"].([]any) {
		item := value.(map[string]any)

		if item["id"] == fixture.id {
			foundApproved = item["status"] == "approved" && item["user_exists"] == false &&
				item["user_uid"] == fixture.user.user.UID && item["user_id"] == nil
		}
	}

	if !foundApproved {
		t.Fatal("deleted user missing from review history", list)
	}

	list, _ = fixture.send("GET", "/admin/deletion-requests?status=rejected", nil, fixture.reviewer, 200)

	if list["total"] != float64(1) || len(list["items"].([]any)) != 1 || list["items"].([]any)[0].(map[string]any)["status"] != "rejected" {
		t.Fatal("outcome filter did not match history", list)
	}
}

// verifyAdministratorApplications 检查自我审核拒绝和最后一次管理员提交的保护措施
func (fixture *deletionFixture) verifyAdministratorApplications() {
	t := fixture.t
	t.Helper()
	// 管理员可以应用，但无法查看自己的应用
	accountAdmin := fixture.secondAdmin
	var accountSession model.Session

	if _, err := database.E.Where("user_id=? AND audience='account'", fixture.secondAdmin.user.ID).Get(&accountSession); err != nil {
		t.Fatal(err)
	}

	accountAdmin.csrf = accountSession.CSRF
	adminRequest := fixture.apply(accountAdmin)
	fixture.send(
		"POST",
		deletionReviewPath(fixture.secondAdmin.user.UID, adminRequest),
		map[string]any{"decision": "reject", "reason": "Self review"},
		fixture.secondAdmin,
		409,
	)
	fixture.send("POST", deletionWithdrawPath(adminRequest), nil, accountAdmin, 200)
	// 即使其他角色发生变化，最后一次管理员提交的内容仍然受到保护
	var admins []model.User

	if err := database.E.Where("admin=true").Find(&admins); err != nil {
		t.Fatal(err)
	}

	defer func() {
		for _, u := range admins {
			database.E.Exec("UPDATE users SET admin=true WHERE id=?", u.ID)
		}
	}()

	if _, err := database.E.Exec("UPDATE users SET admin=false WHERE id<>?", fixture.secondAdmin.user.ID); err != nil {
		t.Fatal(err)
	}

	fixture.send("POST", "/account/deletion-request", map[string]any{"confirm_uid": fixture.secondAdmin.user.UID}, accountAdmin, 409)
}
