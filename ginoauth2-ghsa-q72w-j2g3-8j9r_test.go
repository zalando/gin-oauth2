package ginoauth2_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ginoauth2 "github.com/zalando/gin-oauth2"
	"github.com/zalando/gin-oauth2/zalando"
	"golang.org/x/oauth2"
)

// Test_GHSA_q72w_j2g3_8j9r verifies that AuthChainOptions does not leave work
// running after VarianceTimer expired. Subtests must not run in parallel
// because VarianceTimer is a package global.
func Test_GHSA_q72w_j2g3_8j9r(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("goroutine_leak_after_timeout", func(t *testing.T) {
		origTimer := ginoauth2.VarianceTimer
		ginoauth2.VarianceTimer = 20 * time.Millisecond
		t.Cleanup(func() { ginoauth2.VarianceTimer = origTimer })

		// Hung tokeninfo backend: returns only if the caller cancels the
		// request or the test is over.
		var started, inFlight atomic.Int64
		release := make(chan struct{})
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started.Add(1)
			inFlight.Add(1)
			defer inFlight.Add(-1)
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(backend.Close)
		t.Cleanup(func() { close(release) })

		ats := []zalando.AccessTuple{{Realm: "/employees", Uid: "x", Cn: "x"}}
		router := gin.New()
		private := router.Group("/private")
		private.Use(ginoauth2.AuthChainOptions(
			ginoauth2.Options{Endpoint: oauth2.Endpoint{TokenURL: backend.URL, AuthURL: backend.URL}},
			zalando.UidCheck(ats),
		))
		private.GET("/a", func(c *gin.Context) {})

		before := runtime.NumGoroutine()

		const n = 200
		for i := 0; i < n; i++ {
			// extractToken() does not validate the token, any value works.
			req := httptest.NewRequest(http.MethodGet, "/private/a", nil)
			req.Header.Set("Authorization", "Bearer anything-at-all")
			w := httptest.NewRecorder()

			start := time.Now()
			router.ServeHTTP(w, req)

			require.Equal(t, http.StatusGatewayTimeout, w.Code, "request %d", i)
			require.Less(t, time.Since(start), 2*time.Second, "request %d not bounded by VarianceTimer", i)
		}

		require.Positive(t, started.Load(), "backend was never reached, test does not exercise the PoC")

		// The outbound tokeninfo calls must have been cancelled.
		assert.Eventually(t, func() bool { return inFlight.Load() == 0 },
			3*time.Second, 20*time.Millisecond,
			"tokeninfo requests still in flight after timeout")
		assert.Zero(t, inFlight.Load(), "tokeninfo requests still in flight after timeout")

		// The goroutines must be gone. Small slack for transport/runtime noise.
		ginoauth2.Transport.CloseIdleConnections()
		const slack = 10
		assert.Eventually(t, func() bool { return runtime.NumGoroutine() <= before+slack },
			3*time.Second, 20*time.Millisecond,
			"goroutine leak: before=%d after=%d (n=%d)", before, runtime.NumGoroutine(), n)
	})

	t.Run("no_write_into_gin_context_after_timeout", func(t *testing.T) {
		const backendDelay = 300 * time.Millisecond

		origTimer := ginoauth2.VarianceTimer
		ginoauth2.VarianceTimer = 50 * time.Millisecond // shorter than backend latency
		t.Cleanup(func() { ginoauth2.VarianceTimer = origTimer })

		var completed atomic.Int64
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(backendDelay) // ordinary latency, deliberately ignores cancellation
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{
				"token_type": "Bearer", "grant_type": "password", "realm": "/employees",
				"expires_in": 3600, "access_token": "victim-token", "scope": ["uid"],
				"uid": "leaked-identity-from-timed-out-request"
			}`)
			completed.Add(1)
		}))
		t.Cleanup(backend.Close)

		ats := []zalando.AccessTuple{{Realm: "/employees", Uid: "leaked-identity-from-timed-out-request", Cn: "Leaked"}}
		handler := ginoauth2.AuthChainOptions(
			ginoauth2.Options{Endpoint: oauth2.Endpoint{TokenURL: backend.URL, AuthURL: backend.URL}},
			zalando.UidCheck(ats),
		)

		w := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodGet, "/private", nil)
		req.Header.Set("Authorization", "Bearer victim-token")
		ctx.Request = req

		start := time.Now()
		handler(ctx)
		require.Less(t, time.Since(start), backendDelay, "handler was not bounded by VarianceTimer")

		assert.Equal(t, http.StatusGatewayTimeout, w.Code)
		assert.True(t, ctx.IsAborted())
		_, ok := ctx.Get("uid")
		assert.False(t, ok, "uid must not be set on a timed-out request")

		// Stand-in for "later, this ctx gets reused by another request":
		// nothing may be written into it after the handler returned.
		assert.Never(t, func() bool {
			_, uidSet := ctx.Get("uid")
			_, cnSet := ctx.Get("cn")
			return uidSet || cnSet
		}, backendDelay+200*time.Millisecond, 10*time.Millisecond,
			"orphaned goroutine wrote identity into *gin.Context after the request had failed")

		// Positive control: the backend answered inside the observation
		// window, so a late write would have been observable.
		assert.Eventually(t, func() bool { return completed.Load() == 1 },
			time.Second, 10*time.Millisecond, "backend never completed, observation window was too short")

		assert.Equal(t, http.StatusGatewayTimeout, w.Code, "response was rewritten after timeout")
	})

	t.Run("client_disconnect_cancels_outbound_request", func(t *testing.T) {
		origTimer := ginoauth2.VarianceTimer
		ginoauth2.VarianceTimer = 30 * time.Second
		t.Cleanup(func() { ginoauth2.VarianceTimer = origTimer })

		var inFlight atomic.Int64
		reached := make(chan struct{}, 1)
		release := make(chan struct{})
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			inFlight.Add(1)
			defer inFlight.Add(-1)
			reached <- struct{}{}
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		t.Cleanup(backend.Close)
		t.Cleanup(func() { close(release) })

		handler := ginoauth2.AuthChainOptions(
			ginoauth2.Options{Endpoint: oauth2.Endpoint{TokenURL: backend.URL, AuthURL: backend.URL}},
			func(*ginoauth2.TokenContainer, *gin.Context) bool { return true },
		)

		reqCtx, cancel := context.WithCancel(context.Background())
		w := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodGet, "/private", nil).WithContext(reqCtx)
		req.Header.Set("Authorization", "Bearer anything-at-all")
		ctx.Request = req

		done := make(chan struct{})
		go func() {
			defer close(done)
			handler(ctx)
		}()
		<-reached
		cancel()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("handler did not return after the client went away")
		}
		assert.True(t, ctx.IsAborted())
		assert.Eventually(t, func() bool { return inFlight.Load() == 0 },
			3*time.Second, 10*time.Millisecond, "tokeninfo request still in flight")
	})

	t.Run("empty_chain_fails_closed", func(t *testing.T) {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"token_type":"Bearer","grant_type":"password","realm":"/employees",
				"expires_in":3600,"access_token":"tok","scope":["uid"],"uid":"x"}`)
		}))
		t.Cleanup(backend.Close)

		handler := ginoauth2.AuthChainOptions(
			ginoauth2.Options{Endpoint: oauth2.Endpoint{TokenURL: backend.URL, AuthURL: backend.URL}},
		)
		w := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodGet, "/private", nil)
		req.Header.Set("Authorization", "Bearer tok")
		ctx.Request = req

		start := time.Now()
		handler(ctx)
		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.True(t, ctx.IsAborted())
		assert.Less(t, time.Since(start), 2*time.Second)
	})

	t.Run("malformed_tokeninfo_does_not_panic", func(t *testing.T) {
		valid := func() map[string]interface{} {
			return map[string]interface{}{
				"token_type": "Bearer", "grant_type": "password", "realm": "/employees",
				"expires_in": float64(3600), "access_token": "tok",
				"scope": []interface{}{"uid"}, "uid": "x",
			}
		}
		tok := &oauth2.Token{AccessToken: "tok", TokenType: "Bearer"}

		tc, err := ginoauth2.ParseTokenContainer(tok, valid())
		require.NoError(t, err)
		assert.Equal(t, "x", tc.Scopes["uid"])

		mutate := map[string]func(map[string]interface{}){
			"token_type missing":   func(m map[string]interface{}) { delete(m, "token_type") },
			"token_type wrong":     func(m map[string]interface{}) { m["token_type"] = 1 },
			"grant_type missing":   func(m map[string]interface{}) { delete(m, "grant_type") },
			"grant_type wrong":     func(m map[string]interface{}) { m["grant_type"] = nil },
			"realm missing":        func(m map[string]interface{}) { delete(m, "realm") },
			"realm wrong":          func(m map[string]interface{}) { m["realm"] = []interface{}{} },
			"expires_in missing":   func(m map[string]interface{}) { delete(m, "expires_in") },
			"expires_in string":    func(m map[string]interface{}) { m["expires_in"] = "3600" },
			"expires_in negative":  func(m map[string]interface{}) { m["expires_in"] = float64(-1) },
			"expires_in huge":      func(m map[string]interface{}) { m["expires_in"] = float64(1e300) },
			"access_token missing": func(m map[string]interface{}) { delete(m, "access_token") },
			"access_token wrong":   func(m map[string]interface{}) { m["access_token"] = 42 },
			"scope missing":        func(m map[string]interface{}) { delete(m, "scope") },
			"scope wrong type":     func(m map[string]interface{}) { m["scope"] = "uid" },
			"scope entry wrong":    func(m map[string]interface{}) { m["scope"] = []interface{}{1} },
		}
		for name, fn := range mutate {
			m := valid()
			fn(m)
			assert.NotPanics(t, func() {
				got, err := ginoauth2.ParseTokenContainer(tok, m)
				assert.Error(t, err, name)
				assert.Nil(t, got, name)
			}, name)
		}

		assert.NotPanics(t, func() {
			_, err := ginoauth2.ParseTokenContainer(tok, nil)
			assert.Error(t, err)
			_, err = ginoauth2.ParseTokenContainer(nil, valid())
			assert.Error(t, err)
		})

		// end to end: broken and oversized bodies yield 401 and never panic
		bodies := map[string]string{
			"null":      "null",
			"not json":  "<html>",
			"empty obj": "{}",
			"oversized": `{"x":"` + strings.Repeat("a", ginoauth2.MaxResponseBodySize+1) + `"}`,
		}
		for name, body := range bodies {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, body)
			}))
			handler := ginoauth2.AuthChainOptions(
				ginoauth2.Options{Endpoint: oauth2.Endpoint{TokenURL: backend.URL, AuthURL: backend.URL}},
				func(*ginoauth2.TokenContainer, *gin.Context) bool { return true },
			)
			w := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(w)
			req := httptest.NewRequest(http.MethodGet, "/private", nil)
			req.Header.Set("Authorization", "Bearer tok")
			ctx.Request = req
			assert.NotPanics(t, func() { handler(ctx) }, name)
			assert.Equal(t, http.StatusUnauthorized, w.Code, name)
			backend.Close()
		}
	})
}
