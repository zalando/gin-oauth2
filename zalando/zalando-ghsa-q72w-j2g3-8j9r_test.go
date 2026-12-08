package zalando

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	ginoauth2 "github.com/zalando/gin-oauth2"
	"golang.org/x/oauth2"
)

func TestChecksWithoutValidUidDoNotPanic(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ats := []AccessTuple{{Realm: "/employees", Uid: "x", Cn: "x"}}

	for name, scopes := range map[string]map[string]interface{}{
		"nil scopes": nil,
		"no uid":     {"other": "y"},
		"int uid":    {"uid": 42},
	} {
		tc := &ginoauth2.TokenContainer{
			Token:  &oauth2.Token{AccessToken: "tok", TokenType: "Bearer"},
			Scopes: scopes,
			Realm:  "/employees",
		}
		for cname, check := range map[string]func(*ginoauth2.TokenContainer, *gin.Context) bool{
			"UidCheck":        UidCheck(ats),
			"GroupCheck":      GroupCheck(ats),
			"NoAuthorization": NoAuthorization(),
		} {
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
			ctx.Request = httptest.NewRequest(http.MethodGet, "/", nil)
			assert.NotPanics(t, func() { assert.False(t, check(tc, ctx), cname+" "+name) }, cname+" "+name)
		}
		_, err := RequestTeamInfo(tc, "http://127.0.0.1:0")
		assert.Error(t, err, name)
	}

	assert.NotPanics(t, func() {
		ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
		assert.False(t, UidCheck(ats)(nil, ctx))
	})
}

func TestRequestTeamInfoContextIsCancelled(t *testing.T) {
	cancelled := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		close(cancelled)
	}))
	defer backend.Close()

	tc := &ginoauth2.TokenContainer{
		Token:  &oauth2.Token{AccessToken: "tok", TokenType: "Bearer"},
		Scopes: map[string]interface{}{"uid": "x"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := RequestTeamInfoContext(ctx, tc, backend.URL)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 2*time.Second)

	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("team API request was not cancelled")
	}
}
