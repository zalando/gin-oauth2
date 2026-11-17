// Package ginoauth2 implements an OAuth2 based authorization
// middleware for the Gin https://github.com/gin-gonic/gin
// webframework.
//
// Example:
//
//	package main
//	import (
//		"flag"
//		"time"
//		"github.com/gin-gonic/gin"
//		"github.com/golang/glog"
//		"github.com/szuecs/gin-glog"
//		"github.com/zalando/gin-oauth2"
//		"golang.org/x/oauth2"
//	)
//
//	var OAuth2Endpoint = oauth2.Endpoint{
//		AuthURL:  "https://token.oauth2.corp.com/access_token",
//		TokenURL: "https://oauth2.corp.com/corp/oauth2/tokeninfo",
//	}
//
//	func UidCheck(tc *TokenContainer, ctx *gin.Context) bool {
//	 uid, ok := tc.Scopes["uid"].(string)
//	 if !ok || uid != "sszuecs" {
//	  return false
//	 }
//	 ctx.Set("uid", uid)
//	 return true
//	}
//
//	func main() {
//		flag.Parse()
//		router := gin.New()
//		router.Use(ginglog.Logger(3 * time.Second))
//		router.Use(gin.Recovery())
//
//		ginoauth2.VarianceTimer = 300 * time.Millisecond // defaults to 10s
//
//		public := router.Group("/api")
//		public.GET("/", func(c *gin.Context) {
//			c.JSON(200, gin.H{"message": "Hello to public world"})
//		})
//
//		private := router.Group("/api/private")
//		private.Use(ginoauth2.Auth(UidCheck, OAuth2Endpoint))
//		private.GET("/", func(c *gin.Context) {
//			c.JSON(200, gin.H{"message": "Hello from private"})
//		})
//
//		glog.Info("bootstrapped application")
//		router.Run(":8081")
package ginoauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/oauth2"
)

// DefaultVarianceTimer is the value used for VarianceTimer if it is not
// set to a positive duration.
const DefaultVarianceTimer = 10 * time.Second

// MaxResponseBodySize limits the number of bytes read from the tokeninfo
// endpoint.
const MaxResponseBodySize = 1 << 20

// VarianceTimer is the deadline of the Auth() and AuthChain() middleware.
// It is applied as a context deadline to the request to AuthInfoURL and
// is checked between the AccessCheckFunctions, such that no work is left
// running after the client received the 504. Custom AccessCheckFunctions
// doing I/O must honor ctx.Request.Context() to be interrupted in time.
// Values <= 0 fall back to DefaultVarianceTimer.
var VarianceTimer time.Duration = DefaultVarianceTimer

// AuthInfoURL is the URL to get information of your token
var AuthInfoURL string

// HTTPClientTimeout is the overall timeout of http requests to AuthInfoURL
// that are made without a context deadline, for example by RequestAuthInfo
// and GetTokenContainer. It should be larger than VarianceTimer.
var HTTPClientTimeout = 30 * time.Second

// Transport to use for client http connections to AuthInfoURL
var Transport = http.Transport{
	DialContext: (&net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext,
	TLSHandshakeTimeout:   5 * time.Second,
	ResponseHeaderTimeout: 30 * time.Second,
	IdleConnTimeout:       90 * time.Second,
	MaxIdleConns:          100,
	MaxIdleConnsPerHost:   10,
}

// TokenContainer stores all relevant token information
type TokenContainer struct {
	Token     *oauth2.Token
	Scopes    map[string]interface{} // LDAP record vom Benutzer (cn, ..
	GrantType string                 // password, ??
	Realm     string                 // services, employees
}

// AccessCheckFunction is a function that checks if a given token grants
// access.
type AccessCheckFunction func(tc *TokenContainer, ctx *gin.Context) bool

type Options struct {
	Endpoint            oauth2.Endpoint
	AccessTokenInHeader bool
}

var accessTokenMask = regexp.MustCompile("[?&]access_token=[^&]+")

func maskAccessToken(a interface{}) string {
	s := fmt.Sprint(a)
	s = accessTokenMask.ReplaceAllString(s, "<MASK>")
	return s
}

func extractToken(r *http.Request) (*oauth2.Token, error) {
	hdr := r.Header.Get("Authorization")
	if hdr == "" {
		return nil, errors.New("no authorization header")
	}

	typ, token, ok := strings.Cut(hdr, " ")
	if !ok {
		return nil, errors.New("invalid authorization header")
	}
	return &oauth2.Token{AccessToken: token, TokenType: typ}, nil
}

func requestAuthInfo(ctx context.Context, o Options, t *oauth2.Token) ([]byte, error) {
	var infoURL string
	if o.AccessTokenInHeader {
		infoURL = AuthInfoURL
	} else {
		var uv = make(url.Values)
		uv.Set("access_token", t.AccessToken)
		infoURL = AuthInfoURL + "?" + uv.Encode()
	}

	client := &http.Client{Transport: &Transport, Timeout: HTTPClientTimeout}
	req, err := http.NewRequestWithContext(ctx, "GET", infoURL, nil)
	if err != nil {
		return nil, err
	}

	if o.AccessTokenInHeader {
		req.Header.Set("Authorization", "Bearer "+t.AccessToken)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBodySize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxResponseBodySize {
		return nil, fmt.Errorf("response of the tokeninfo endpoint exceeds %d bytes", MaxResponseBodySize)
	}
	return body, nil
}

// RequestAuthInfo requests the token information from AuthInfoURL.
// Use RequestAuthInfoContext to be able to cancel the request.
func RequestAuthInfo(t *oauth2.Token) ([]byte, error) {
	return requestAuthInfo(context.Background(), Options{}, t)
}

// RequestAuthInfoContext is like RequestAuthInfo, but the request is
// bound to ctx.
func RequestAuthInfoContext(ctx context.Context, t *oauth2.Token) ([]byte, error) {
	return requestAuthInfo(ctx, Options{}, t)
}

func stringField(data map[string]interface{}, key string) (string, error) {
	v, ok := data[key]
	if !ok {
		return "", fmt.Errorf("missing field %q in token info", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("field %q in token info is not a string", key)
	}
	return s, nil
}

// ParseTokenContainer validates the token information received from the
// tokeninfo endpoint for the given token and returns a TokenContainer.
// It never panics on malformed data, but returns an error instead.
func ParseTokenContainer(t *oauth2.Token, data map[string]interface{}) (*TokenContainer, error) {
	if t == nil {
		return nil, errors.New("no token")
	}
	if data == nil {
		return nil, errors.New("empty token info")
	}

	tdata := make(map[string]interface{})

	ttype, err := stringField(data, "token_type")
	if err != nil {
		return nil, err
	}
	gtype, err := stringField(data, "grant_type")
	if err != nil {
		return nil, err
	}
	realm, err := stringField(data, "realm")
	if err != nil {
		return nil, err
	}
	tok, err := stringField(data, "access_token")
	if err != nil {
		return nil, err
	}
	exp, ok := data["expires_in"].(float64)
	if !ok {
		return nil, errors.New("missing or invalid field \"expires_in\" in token info")
	}
	if math.IsNaN(exp) || exp < 0 || exp > math.MaxInt32 {
		return nil, errors.New("field \"expires_in\" in token info out of range")
	}
	if ttype != t.TokenType {
		return nil, errors.New("token type mismatch")
	}
	if tok != t.AccessToken {
		return nil, errors.New("mismatch between verify request and answer")
	}

	scopes, ok := data["scope"].([]interface{})
	if !ok {
		return nil, errors.New("missing or invalid field \"scope\" in token info")
	}
	for _, scope := range scopes {
		sscope, ok := scope.(string)
		if !ok {
			return nil, errors.New("invalid entry in field \"scope\" in token info")
		}
		sval, ok := data[sscope]
		if ok {
			tdata[sscope] = sval
		}
	}

	return &TokenContainer{
		Token: &oauth2.Token{
			AccessToken: tok,
			TokenType:   ttype,
			Expiry:      time.Now().Add(time.Duration(exp) * time.Second),
		},
		Scopes:    tdata,
		Realm:     realm,
		GrantType: gtype,
	}, nil
}

func getTokenContainerForToken(ctx context.Context, o Options, token *oauth2.Token) (*TokenContainer, error) {
	body, err := requestAuthInfo(ctx, o, token)
	if err != nil {
		errorf("[Gin-OAuth] RequestAuthInfo failed caused by: %s", err)
		return nil, err
	}
	// extract AuthInfo
	var data map[string]interface{}
	err = json.Unmarshal(body, &data)
	if err != nil {
		errorf("[Gin-OAuth] JSON.Unmarshal failed caused by: %s", err)
		return nil, err
	}
	if si, ok := data["error_description"]; ok {
		s, ok := si.(string)
		if !ok {
			s = ""
		}
		errorf("[Gin-OAuth] RequestAuthInfo returned an error: %s", s)
		return nil, errors.New(s)
	}
	return ParseTokenContainer(token, data)
}

// GetTokenContainer requests and validates the token information for
// token. Use GetTokenContainerContext to be able to cancel the request.
func GetTokenContainer(token *oauth2.Token) (*TokenContainer, error) {
	return getTokenContainerForToken(context.Background(), Options{}, token)
}

// GetTokenContainerContext is like GetTokenContainer, but the request is
// bound to ctx.
func GetTokenContainerContext(ctx context.Context, token *oauth2.Token) (*TokenContainer, error) {
	return getTokenContainerForToken(ctx, Options{}, token)
}

func getTokenContainer(ctx context.Context, o Options, r *http.Request) (*TokenContainer, error) {
	oauthToken, err := extractToken(r)
	if err != nil {
		errorf("[Gin-OAuth] Can not extract oauth2.Token, caused by: %s", err)
		return nil, err
	}
	if !oauthToken.Valid() {
		infof("[Gin-OAuth] Invalid Token - nil or expired")
		return nil, errors.New("invalid token")
	}

	tc, err := getTokenContainerForToken(ctx, o, oauthToken)
	if err != nil {
		errorf("[Gin-OAuth] Can not extract TokenContainer, caused by: %s", err)
		return nil, err
	}

	return tc, nil
}

// Valid validates that the AccessToken within TokenContainer is not
// expired and not empty.
func (t *TokenContainer) Valid() bool {
	if t.Token == nil {
		return false
	}
	return t.Token.Valid()
}

// Auth implements a router middleware that can be used to get an
// authenticated and authorized service for the whole router group.
// Example:
//
//	     var endpoints oauth2.Endpoint = oauth2.Endpoint{
//		        AuthURL:  "https://token.oauth2.corp.com/access_token",
//		        TokenURL: "https://oauth2.corp.com/corp/oauth2/tokeninfo",
//	     }
//	     var acl []ginoauth2.AccessTuple = []ginoauth2.AccessTuple{{"employee", 1070, "sszuecs"}, {"employee", 1114, "njuettner"}}
//	     router := gin.Default()
//		private := router.Group("")
//		private.Use(ginoauth2.Auth(ginoauth2.UidCheck, ginoauth2.endpoints))
//		private.GET("/api/private", func(c *gin.Context) {
//			c.JSON(200, gin.H{"message": "Hello from private"})
//		})
func Auth(accessCheckFunction AccessCheckFunction, endpoints oauth2.Endpoint) gin.HandlerFunc {
	return AuthChain(endpoints, accessCheckFunction)
}

// AuthChain is a router middleware that can be used to get an authenticated
// and authorized service for the whole router group. Similar to Auth, but
// takes a chain of AccessCheckFunctions and only fails if all of them fails.
// Example:
//
//	     var endpoints oauth2.Endpoint = oauth2.Endpoint{
//		        AuthURL:  "https://token.oauth2.corp.com/access_token",
//		        TokenURL: "https://oauth2.corp.com/corp/oauth2/tokeninfo",
//	     }
//	     var acl []ginoauth2.AccessTuple = []ginoauth2.AccessTuple{{"employee", 1070, "sszuecs"}, {"employee", 1114, "njuettner"}}
//	     router := gin.Default()
//		    private := router.Group("")
//	     checkChain := []AccessCheckFunction{
//	         ginoauth2.UidCheck,
//	         ginoauth2.GroupCheck,
//	     }
//	     private.Use(ginoauth2.AuthChain(checkChain, ginoauth2.endpoints))
//	     private.GET("/api/private", func(c *gin.Context) {
//	         c.JSON(200, gin.H{"message": "Hello from private"})
//	     })
func AuthChain(endpoint oauth2.Endpoint, accessCheckFunctions ...AccessCheckFunction) gin.HandlerFunc {
	return AuthChainOptions(Options{Endpoint: endpoint}, accessCheckFunctions...)
}

// AuthChainOptions is like AuthChain, but takes Options. The token
// verification and all AccessCheckFunctions run synchronously on the
// request goroutine, bound by a context with the deadline VarianceTimer.
// If the deadline is exceeded the request is aborted with 504 and the
// outbound request to the tokeninfo endpoint is cancelled.
func AuthChainOptions(o Options, accessCheckFunctions ...AccessCheckFunction) gin.HandlerFunc {
	// init
	AuthInfoURL = o.Endpoint.TokenURL
	// middleware
	return func(ctx *gin.Context) {
		t := time.Now()

		timeout := VarianceTimer
		if timeout <= 0 {
			timeout = DefaultVarianceTimer
		}
		reqCtx, cancel := context.WithTimeout(ctx.Request.Context(), timeout)
		defer cancel()

		// interrupted aborts the request if reqCtx is done and reports
		// whether it did.
		interrupted := func() bool {
			switch err := reqCtx.Err(); {
			case err == nil:
				return false
			case errors.Is(err, context.DeadlineExceeded) && ctx.Request.Context().Err() == nil:
				ctx.AbortWithError(http.StatusGatewayTimeout, errors.New("authorization check overtime"))
				infofv2("[Gin-OAuth] %12v %s overtime", time.Since(t), ctx.Request.URL.Path)
			default:
				// the client went away, nobody is waiting for a response
				ctx.Abort()
				infofv2("[Gin-OAuth] %12v %s canceled", time.Since(t), ctx.Request.URL.Path)
			}
			return true
		}

		tokenContainer, err := getTokenContainer(reqCtx, o, ctx.Request)
		if err != nil {
			if interrupted() {
				return
			}
			// set LOCATION header to auth endpoint such that the user can easily get a new access-token
			ctx.Writer.Header().Set("Location", o.Endpoint.AuthURL)
			ctx.AbortWithError(http.StatusUnauthorized, errors.New("no token in context"))
			infofv2("[Gin-OAuth] %12v %s access not allowed", time.Since(t), ctx.Request.URL.Path)
			return
		}

		if !tokenContainer.Valid() {
			// set LOCATION header to auth endpoint such that the user can easily get a new access-token
			ctx.Writer.Header().Set("Location", o.Endpoint.AuthURL)
			ctx.AbortWithError(http.StatusUnauthorized, errors.New("invalid Token"))
			infofv2("[Gin-OAuth] %12v %s access not allowed", time.Since(t), ctx.Request.URL.Path)
			return
		}

		for _, fn := range accessCheckFunctions {
			if interrupted() {
				return
			}
			if fn(tokenContainer, ctx) {
				infofv2("[Gin-OAuth] %12v %s access allowed", time.Since(t), ctx.Request.URL.Path)
				return
			}
		}

		// a check function failing because of the deadline is a timeout, not a denial
		if interrupted() {
			return
		}
		// also reached with an empty chain: fail closed
		ctx.AbortWithError(http.StatusForbidden, errors.New("access to the Resource is forbidden"))
		infofv2("[Gin-OAuth] %12v %s access not allowed", time.Since(t), ctx.Request.URL.Path)
	}
}

// RequestLogger is a middleware that logs all the request and prints
// relevant information.  This can be used for logging all the
// requests that contain important information and are authorized.
// The assumption is that the request to log has a content and an Id
// identifiying who made the request uIdKey string to use as key to
// get the uid from the context contentKey string to use as key to get
// the content to be logged from the context.
//
// Example:
//
//	     var endpoints oauth2.Endpoint = oauth2.Endpoint{
//		        AuthURL:  "https://token.oauth2.corp.com/access_token",
//		        TokenURL: "https://oauth2.corp.com/corp/oauth2/tokeninfo",
//	     }
//	     var acl []ginoauth2.AccessTuple = []ginoauth2.AccessTuple{{"employee", 1070, "sszuecs"}, {"employee", 1114, "njuettner"}}
//	     router := gin.Default()
//	     router.Use(ginoauth2.RequestLogger([]string{"uid"}, "data"))
func RequestLogger(keys []string, contentKey string) gin.HandlerFunc {
	return func(c *gin.Context) {
		request := c.Request
		c.Next()
		err := c.Errors
		if request.Method != "GET" && err == nil {
			if data, ok := c.Get(contentKey); !ok {
				values := make([]string, 0)
				for _, key := range keys {
					val, keyPresent := c.Get(key)
					if keyPresent {
						values = append(values, fmt.Sprint(val))
					}
				}
				infof("[Gin-OAuth] Request: %+v for %s", data, strings.Join(values, "-"))
			}
		}
	}
}

// vim: ts=4 sw=4 noexpandtab nolist syn=go
