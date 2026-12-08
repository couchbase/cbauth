// @author Couchbase <info@couchbase.com>
// @copyright 2015-2023 Couchbase, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package cbauthimpl contains internal implementation details of
// cbauth. It's APIs are subject to change without notice.
package cbauthimpl

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/couchbase/cbauth/httpreq"
	"github.com/couchbase/cbauth/utils"
)

// TLSRefreshCallback type describes callback for reinitializing TLSConfig when ssl certificate
// or client cert auth setting changes.
type TLSRefreshCallback func() error

const (
	CFG_CHANGE_CERTS_TLSCONFIG uint64 = 1 << iota
	CFG_CHANGE_CLUSTER_ENCRYPTION
	CFG_CHANGE_CLIENT_CERTS_TLSCONFIG
	CFG_CHANGE_GUARDRAIL_STATUSES
	CFG_CHANGE_CRL
	_MAX_CFG_CHANGE_FLAGS
)

// ConfigRefreshCallback type describes the callback called when any of the following
// are updated:
// 1. SSL certificates
// 2. TLS configuration
// 3. Cluster encryption configuration
//
// The clients are notified of the configuration changes by OR'ing
// the appropriate flags defined above and passing them as an argument to the
// callback function.
type ConfigRefreshCallback func(uint64) error

// CRLScope identifies which connection type a CRL policy applies to.
type CRLScope string

const (
	CRLScopeClientAuth CRLScope = "clientAuth"
	CRLScopeNodeToNode CRLScope = "nodeToNode"
)

// CRLPolicy controls how certificate revocation check results are handled.
// These values are the wire format ns_server pushes in
// tlsConfig.crlPolicyPerScope, so they must stay in sync with
// crl_mode_to_binary/1 in ns_server's menelaus_cbauth.erl.
type CRLPolicy string

const (
	// CRLPolicyDisabled skips CRL checking entirely.
	CRLPolicyDisabled CRLPolicy = "Disabled"
	// CRLPolicyPermissive aborts only when the certificate is known-revoked;
	// undetermined status is allowed through.
	CRLPolicyPermissive CRLPolicy = "Permissive"
	// CRLPolicyRequire aborts when the certificate is revoked or its status
	// cannot be determined.
	CRLPolicyRequire CRLPolicy = "Require"
)

// CRLPolicyPerScope holds independent CRL policies for each connection scope.
type CRLPolicyPerScope struct {
	ClientAuth CRLPolicy `json:"clientAuth"`
	NodeToNode CRLPolicy `json:"nodeToNode"`
}

// forScope returns the CRL policy configured for scope. Both scope and the
// policy ns_server sent for it have to be exactly one of the defined constants:
// an unknown scope means the caller passed a bad argument, and an unknown or
// empty policy means CRL settings never arrived, and neither is quietly treated
// as "no CRL checking".
func (p CRLPolicyPerScope) forScope(scope CRLScope) (CRLPolicy, error) {
	var policy CRLPolicy
	switch scope {
	case CRLScopeClientAuth:
		policy = p.ClientAuth
	case CRLScopeNodeToNode:
		policy = p.NodeToNode
	default:
		return "", fmt.Errorf("invalid scope %q", scope)
	}

	switch policy {
	case CRLPolicyDisabled, CRLPolicyPermissive, CRLPolicyRequire:
		return policy, nil
	}
	return "", fmt.Errorf("invalid CRL policy %q for scope %q", policy, scope)
}

// TLSConfig contains tls settings to be used by cbauth clients
// When something in tls config changes user is notified via TLSRefreshCallback
type TLSConfig struct {
	MinVersion                 uint16
	CipherSuites               []uint16
	CipherSuiteNames           []string
	CipherSuiteOpenSSLNames    []string
	PreferServerCipherSuites   bool
	ClientAuthType             tls.ClientAuthType
	ShouldClientsUseClientCert bool
	present                    bool
	PrivateKeyPassphrase       []byte
	ClientPrivateKeyPassphrase []byte
	CRLPolicyPerScope          CRLPolicyPerScope
	crlVersion                 int
}

// ClusterEncryptionConfig contains info about whether to use SSL ports for
// communication channels and whether to disable non-SSL ports.
type ClusterEncryptionConfig struct {
	EncryptData        bool
	DisableNonSSLPorts bool
}

type tlsConfigImport struct {
	MinTLSVersion              string
	Ciphers                    []uint16
	CipherNames                []string
	CipherOpenSSLNames         []string
	CipherOrder                bool
	Present                    bool
	PrivateKeyPassphrase       []byte
	ClientPrivateKeyPassphrase []byte
	CRLPolicyPerScope          CRLPolicyPerScope `json:"crlPolicyPerScope"`
	CRLVersion                 int               `json:"crlVersion"`
}

type CacheConfig struct {
	UuidCacheSize       int `json:"uuidCacheSize"`
	UserBktsCacheSize   int `json:"userBktsCacheSize"`
	UpCacheSize         int `json:"upCacheSize"`
	AuthCacheSize       int `json:"authCacheSize"`
	ClientCertCacheSize int `json:"clientCertCacheSize"`
	CRLCacheSize        int `json:"crlCacheSize"`
}

// GuardrailStatus contains the current status for a resource that we want
// a service to be aware of.
// Severity may be one of the following, in ascending order of severity:
// - "serious"
// - "critical"
// - "maximum" (equivalently known as "Critical Enforcement")
type GuardrailStatus struct {
	Resource string `json:"resource"`
	Severity string `json:"severity"`
}

// ErrNoAuth is an error that is returned when the user credentials
// are not recognized
var ErrNoAuth = errors.New("Authentication failure")

// ErrNoUuid is an error that is returned when the uuid for user is
// empty
var ErrNoUuid = errors.New("No UUID for user")

// ErrCallbackAlreadyRegistered is used to signal that callback is already registered
var ErrCallbackAlreadyRegistered = errors.New("Callback is already registered")

// ErrUserNotFound is used to signal when username can't be extracted from client certificate.
var ErrUserNotFound = errors.New("Username not found")

// ErrClientCertificateRequired is used to signal that client certificate
// authentication is mandatory but no certificate was presented.
var ErrClientCertificateRequired = errors.New("Client certificate is required")

// ErrCredentialsExpired is returned when credentials have expired
var ErrCredentialsExpired = errors.New("Credentials have expired")

// ErrKeysNotAvailable is returned if ns_server hasn't provided the encryption keys yet
var ErrKeysNotAvailable = errors.New("Keys are not available yet")

// ErrCredentialNotFound is returned by GetCredential when the requested
// credential id does not exist (ns_server returned HTTP 404).
var ErrCredentialNotFound = errors.New("credential not found")

// ErrInsufficientPermissions is returned when the user lacks RBAC permission
// to perform the requested operation (e.g., consume permission for credentials).
var ErrInsufficientPermissions = errors.New("insufficient permissions")

// ErrServiceGuardrailBlocked is returned when the calling service is not
// listed in the credential's allowedServices guardrail.
var ErrServiceGuardrailBlocked = errors.New("service not allowed by guardrail")

// ErrStoredCredentialExpired is returned when a stored credential's TTL
// (expiresAt) has passed.
var ErrStoredCredentialExpired = errors.New("stored credential has expired")

// ErrSchemaVersionUnsupported is returned when a credential uses a schema
// version that this version of cbauth does not support.
var ErrSchemaVersionUnsupported = errors.New("unsupported credential schema version")

const (
	uaCbauthSuffix  = "cbauth"
	uaCbauthVersion = ""

	// gregorianToUnixEpochSeconds represents the number of seconds between
	// Gregorian year 0 and Unix epoch (1970-01-01)
	gregorianToUnixEpochSeconds int64 = 62167219200
)

var userAgent = utils.MakeUserAgent(uaCbauthSuffix, uaCbauthVersion)

// Node struct is used as part of Cache messages to describe creds and
// ports of some cluster node.
type Node struct {
	Host     string
	User     string
	Password string
	Ports    []int
	Local    bool
}

func matchHost(n Node, host string) bool {
	NodeHostIP := net.ParseIP(n.Host)
	HostIP := net.ParseIP(host)

	if NodeHostIP.IsLoopback() {
		// A Go service using the SDK gets its node IPs from
		// /pools/default/nodeServices.
		// This provides a blank IP for localhost nodes, which we will see for a
		// cluster_run. The SDK assigns the IP that it contacted the node on as
		// the IP for those blank nodes. The Go service will then fetch the
		// memcached credentials through cbauth, requesting the credentials for
		// that IP.
		// To ensure that we are able to provide credentials for that IP, we
		// assume that any loopback node is possibly the desired node, and rely
		// on the port check in the calling function to identify the correct one
		return true
	}
	if HostIP.IsLoopback() && n.Local {
		return true
	}

	// If both are IP addresses then use the standard API to check if they are equal.
	if NodeHostIP != nil && HostIP != nil {
		return HostIP.Equal(NodeHostIP)
	}
	return host == n.Host
}

func getMemcachedCreds(n Node, host string, port int) (user, password string) {
	if !matchHost(n, host) {
		return "", ""
	}
	for _, p := range n.Ports {
		if p == port {
			return n.User, n.Password
		}
	}
	return "", ""
}

type credsDB struct {
	clusterUUID             string
	nodeUUID                string
	nodes                   []Node
	authCheckURL            string
	permissionCheckURL      string
	uuidCheckURL            string
	userBucketsURL          string
	keysDropCompleteURL     string
	importEncryptionKeysURL string
	getCredentialBaseURL    string
	specialUser             string
	specialPasswords        []string
	permissionsVersion      string
	userVersion             string
	authVersion             string
	certVersion             int
	clientCertVersion       int
	extractUserFromCertURL  string
	clientCertAuthVersion   string
	clusterEncryptionConfig ClusterEncryptionConfig
	tlsConfig               TLSConfig
	crlsValidateURL         string
	lastHeard               time.Time
	cacheConfig             CacheConfig
	guardrailStatuses       []GuardrailStatus
}

// Cache is a structure into which the revrpc json is unmarshalled
type Cache struct {
	Nodes                   []Node
	AuthCheckURL            string `json:"authCheckUrl"`
	PermissionCheckURL      string `json:"permissionCheckUrl"`
	UuidCheckURL            string
	UserBucketsURL          string
	KeysDropCompleteURL     string   `json:"keysDropCompleteURL"`
	ImportEncryptionKeysURL string   `json:"importEncryptionKeysURL"`
	GetCredentialBaseURL    string   `json:"getCredentialBaseURL"`
	SpecialUser             string   `json:"specialUser"`
	SpecialPasswords        []string `json:"specialPasswords"`
	PermissionsVersion      string
	UserVersion             string
	AuthVersion             string
	CertVersion             int
	ClientCertVersion       int
	ExtractUserFromCertURL  string                  `json:"extractUserFromCertURL"`
	ClientCertAuthState     string                  `json:"clientCertAuthState"`
	ClientCertAuthVersion   string                  `json:"clientCertAuthVersion"`
	ClusterEncryptionConfig ClusterEncryptionConfig `json:"clusterEncryptionConfig"`
	TLSConfig               tlsConfigImport         `json:"tlsConfig"`
	CacheConfig             CacheConfig             `json:"cacheConfig"`
	GuardrailStatuses       []GuardrailStatus       `json:"guardrailStatuses"`
	CRLsValidateURL         string                  `json:"crlsValidateUrl"`
}

// Cache is a structure into which the revrpc json is unmarshalled if
// used from external service
type CacheExt struct {
	AuthCheckEndpoint           string
	AuthVersion                 string
	PermissionCheckEndpoint     string
	PermissionsVersion          string
	ExtractUserFromCertEndpoint string
	ClientCertAuthVersion       string
	ClientCertAuthState         string
	NodeUUID                    string
	ClusterUUID                 string
}

type KeyDataType struct {
	TypeName   string `json:"typeName"`
	BucketUUID string `json:"bucketUUID"` // UUID is used only when Type is "bucket"
}

type RefreshKeysCallback func(KeyDataType) error
type GetInUseKeysCallback func(KeyDataType) ([]string, error)
type DropKeysCallback func(KeyDataType, []string)
type SynchronizeKeyFilesCallback func(KeyDataType) error

type DropKeysData struct {
	DataType KeyDataType `json:"dataType"`
	Keys     []string    `json:"keys"`
}

type EncrKeysInfo struct {
	ActiveKeyId       string
	Keys              []EaRKey
	UnavailableKeyIds []string
	Path              string // Where encrypted keys are stored
}

type keysDB struct {
	encrKeys                    map[KeyDataType]*EncrKeysInfo
	refreshKeysCallback         RefreshKeysCallback
	getInUseKeysCallback        GetInUseKeysCallback
	dropKeysCallback            DropKeysCallback
	synchronizeKeyFilesCallback SynchronizeKeyFilesCallback
	updateKeysCh                chan struct{} // Channel to signal when UpdateKeysDB is called
	registerKeysCh              chan struct{} // Channel to signal when RegisterEncryptionKeysCallbacks is called
}

type KeysCache struct {
	DataType          KeyDataType `json:"dataType"`
	ActiveKeyId       string      `json:"active"`
	Keys              []EaRKey    `json:"keys"`
	UnavailableKeyIds []string    `json:"unavailableKeys"`
	Path              string      `json:"path"`
}

type EaRKey struct {
	Id     string `json:"id"`
	Cipher string `json:"cipher"`
	Key    []byte `json:"key"`
}

// Void is a structure that represents empty revrpc payload
type Void *struct{}

// CredsImpl implements cbauth.Creds interface.
type CredsImpl struct {
	name   string
	domain string
	extras string
	expiry int64
	s      *Svc
}

type CacheStats struct {
	Name    string `json:"name"`
	MaxSize int    `json:"maxSize"`
	Size    int    `json:"size"`
	Hit     uint64 `json:"hit"`
	Miss    uint64 `json:"miss"`
}

// Name method returns user name (e.g. for auditing)
func (c *CredsImpl) Name() string {
	return c.name
}

// Domain method returns user domain (for auditing)
func (c *CredsImpl) Domain() string {
	switch c.domain {
	case "admin", "ro_admin":
		return "builtin"
	}
	return c.domain
}

// User method returns user and domain for non-auditing purpose.
func (c *CredsImpl) User() (name, domain string) {
	return c.name, c.domain
}

// checkExpiry verifies if the credentials have expired
func (c *CredsImpl) checkExpiry() error {
	if expiry := c.Expiry(); expiry > 0 {
		now := time.Now().Unix()
		if now > expiry {
			return ErrCredentialsExpired
		}
	}
	return nil
}

// IsAllowed method returns true if the permission is granted
// for these credentials
func (c *CredsImpl) IsAllowed(permission string) (bool, error) {
	if err := c.checkExpiry(); err != nil {
		return false, err
	}
	return checkPermission(c.s, c.name, c.domain, c.extras, permission, true)
}

// IsAllowedInternal method returns true if the permission is
// granted for these credentials
func (c *CredsImpl) IsAllowedInternal(permission string) (bool, error) {
	if err := c.checkExpiry(); err != nil {
		return false, err
	}
	return checkPermission(c.s, c.name, c.domain, c.extras, permission, false)
}

func (c *CredsImpl) GetBuckets() ([]string, error) {
	if err := c.checkExpiry(); err != nil {
		return nil, err
	}
	return GetUserBuckets(c.s, c.name, c.domain, c.extras)
}

// Expiry returns the expiry time in Unix timestamp format, or 0 if no expiry
func (c *CredsImpl) Expiry() int64 {
	return c.expiry
}

// Extras returns the raw extras string (additional authentication context)
func (c *CredsImpl) Extras() string {
	return c.extras
}

// GetCredential retrieves the decrypted credential on behalf of the
// authenticated user represented by these Creds.  The RBAC consume
// permission check on ns_server is performed against this user's identity.
func (c *CredsImpl) GetCredential(id string) (*Credential, error) {
	if err := c.checkExpiry(); err != nil {
		return nil, err
	}
	return GetCredential(c.s, id, c.name, c.domain, c.extras)
}

func verifySpecialCreds(db *credsDB, user, password string) bool {
	if len(user) == 0 || user[0] != '@' {
		return false
	}
	for _, sp := range db.specialPasswords {
		if password == sp {
			return true
		}
	}
	return false
}

type semaphore chan int

func (s semaphore) signal() {
	<-s
}

func (s semaphore) wait() {
	s <- 1
}

const cfgChangeRetryInterval = 5 * time.Second

type cfgChangeNotifier struct {
	l sync.Mutex
	// The flags still owed to the callback. They are kept here rather than
	// carried by ch so that nothing can discard flags that a coalesced
	// notification, or a callback that failed, has yet to deliver.
	pending       uint64
	ch            chan struct{}
	callback      ConfigRefreshCallback
	retryInterval time.Duration
}

func newCfgChangeNotifier() *cfgChangeNotifier {
	return &cfgChangeNotifier{
		ch:            make(chan struct{}, 1),
		retryInterval: cfgChangeRetryInterval,
	}
}

func (n *cfgChangeNotifier) notifyCfgChangeLocked(changes uint64) {
	n.pending |= changes
	// Just a wake-up: the flags are in n.pending, so dropping a token that the
	// loop has not picked up yet loses nothing.
	select {
	case n.ch <- struct{}{}:
	default:
	}
}

func (n *cfgChangeNotifier) notifyCfgChange(changes uint64) {
	n.l.Lock()
	defer n.l.Unlock()
	n.notifyCfgChangeLocked(changes)
}

// takePending hands the flags accumulated so far to the caller, which then owes
// their delivery to the callback.
func (n *cfgChangeNotifier) takePending() uint64 {
	n.l.Lock()
	defer n.l.Unlock()

	changes := n.pending
	n.pending = 0
	return changes
}

// requeuePending takes flags back after a delivery attempt failed.
func (n *cfgChangeNotifier) requeuePending(changes uint64) {
	n.l.Lock()
	defer n.l.Unlock()

	n.pending |= changes
}

func (n *cfgChangeNotifier) registerCallback(callback ConfigRefreshCallback) error {
	n.l.Lock()
	defer n.l.Unlock()

	if n.callback != nil {
		return ErrCallbackAlreadyRegistered
	}

	n.callback = callback
	n.notifyCfgChangeLocked(_MAX_CFG_CHANGE_FLAGS - 1)
	return nil
}

func (n *cfgChangeNotifier) getCallback() ConfigRefreshCallback {
	n.l.Lock()
	defer n.l.Unlock()

	return n.callback
}

func (n *cfgChangeNotifier) maybeExecuteCallback(changes uint64) error {
	callback := n.getCallback()

	if callback != nil {
		return callback(changes)
	}
	return nil
}

func (n *cfgChangeNotifier) loop() {
	retry := (<-chan time.Time)(nil)

	for {
		select {
		case <-retry:
		case <-n.ch:
		}
		retry = nil

		changes := n.takePending()
		if changes == 0 {
			continue
		}

		if err := n.maybeExecuteCallback(changes); err != nil {
			// The callback did not act on them, so they are still owed. Any
			// notification arriving from now on joins this set rather than
			// replacing it.
			n.requeuePending(changes)
			retry = time.After(n.retryInterval)
		}
	}
}

// NOTE: Type 'tlsNotifier' will be removed when all the clients start
//
//	using the new 'RegisterConfigRefreshCallback' API.
type tlsNotifier struct {
	l        sync.Mutex
	ch       chan struct{}
	callback TLSRefreshCallback
}

func newTLSNotifier() *tlsNotifier {
	return &tlsNotifier{
		ch: make(chan struct{}, 1),
	}
}

func (n *tlsNotifier) notifyTLSChangeLocked() {
	select {
	case n.ch <- struct{}{}:
	default:
	}
}

func (n *tlsNotifier) notifyTLSChange() {
	n.l.Lock()
	defer n.l.Unlock()
	n.notifyTLSChangeLocked()
}

func (n *tlsNotifier) registerCallback(callback TLSRefreshCallback) error {
	n.l.Lock()
	defer n.l.Unlock()

	if n.callback != nil {
		return ErrCallbackAlreadyRegistered
	}

	n.callback = callback
	n.notifyTLSChangeLocked()
	return nil
}

func (n *tlsNotifier) getCallback() TLSRefreshCallback {
	n.l.Lock()
	defer n.l.Unlock()

	return n.callback
}

func (n *tlsNotifier) maybeExecuteCallback() error {
	callback := n.getCallback()

	if callback != nil {
		return callback()
	}
	return nil
}

func (n *tlsNotifier) loop() {
	retry := (<-chan time.Time)(nil)

	for {
		select {
		case <-retry:
			retry = nil
		case <-n.ch:
		}

		err := n.maybeExecuteCallback()

		if err == nil {
			retry = nil
			continue
		}

		if retry == nil {
			retry = time.After(5 * time.Second)
		}
	}
}

// Svc is a struct that holds state of cbauth service.
type Svc struct {
	l                   sync.RWMutex
	db                  *credsDB
	keysDb              keysDB
	staleErr            error
	freshChan           chan struct{}
	uuidCache           ReqCache
	userBktsCache       ReqCache
	upCache             ReqCache
	authCache           *utils.Cache
	authCacheOnce       sync.Once
	clientCertCache     *utils.Cache
	clientCertCacheOnce sync.Once
	crlCache            *utils.Cache
	crlCacheOnce        sync.Once
	httpClient          *http.Client
	semaphore           semaphore
	tlsNotifier         *tlsNotifier
	cfgChangeNotifier   *cfgChangeNotifier
	hostport            string
	user                string
	password            string
	heartbeatInterval   int
	heartbeatWait       int
	clusterUUID         string
}

// Cache sizes should come from ns_server. But in case they are not, we need to
// have some defaults for them.
const defaultUuidCacheSize = 256
const defaultUserBktsCacheSize = 1024
const defaultUpCacheSize = 10240
const defaultAuthCacheSize = 256
const defaultClientCertCacheSize = 256
const defaultCRLCacheSize = 1024

func cacheToCredsDB(c *Cache) (db *credsDB) {
	db = &credsDB{
		nodes:                   c.Nodes,
		authCheckURL:            c.AuthCheckURL,
		permissionCheckURL:      c.PermissionCheckURL,
		uuidCheckURL:            c.UuidCheckURL,
		userBucketsURL:          c.UserBucketsURL,
		keysDropCompleteURL:     c.KeysDropCompleteURL,
		importEncryptionKeysURL: c.ImportEncryptionKeysURL,
		getCredentialBaseURL:    c.GetCredentialBaseURL,
		specialUser:             c.SpecialUser,
		specialPasswords:        c.SpecialPasswords,
		permissionsVersion:      c.PermissionsVersion,
		userVersion:             c.UserVersion,
		authVersion:             c.AuthVersion,
		certVersion:             c.CertVersion,
		clientCertVersion:       c.ClientCertVersion,
		extractUserFromCertURL:  c.ExtractUserFromCertURL,
		clientCertAuthVersion:   c.ClientCertAuthVersion,
		clusterEncryptionConfig: c.ClusterEncryptionConfig,
		tlsConfig:               importTLSConfig(&c.TLSConfig, c.ClientCertAuthState),
		cacheConfig:             c.CacheConfig,
		guardrailStatuses:       c.GuardrailStatuses,
		crlsValidateURL:         c.CRLsValidateURL,
	}
	return
}

func (s *Svc) cacheToCredsDBExt(c *CacheExt) (db *credsDB) {
	tlsConfig := TLSConfig{
		ClientAuthType: getAuthType(c.ClientCertAuthState),
	}
	db = &credsDB{
		authCheckURL:       s.buildUrl(c.AuthCheckEndpoint),
		permissionCheckURL: s.buildUrl(c.PermissionCheckEndpoint),
		permissionsVersion: c.PermissionsVersion,
		authVersion:        c.AuthVersion,
		extractUserFromCertURL: s.buildUrl(
			c.ExtractUserFromCertEndpoint),
		clientCertAuthVersion: c.ClientCertAuthVersion,
		specialUser:           s.user,
		specialPasswords:      []string{s.password},
		tlsConfig:             tlsConfig,
		nodeUUID:              c.NodeUUID,
		clusterUUID:           c.ClusterUUID,
		lastHeard:             time.Now(),
	}
	return
}

func updateDBLocked(s *Svc, db *credsDB) {
	s.db = db
	if s.freshChan != nil {
		close(s.freshChan)
		s.freshChan = nil
	}
}

// UpdateDBExt is a revrpc method that is used by ns_server update external
// cbauth state.
func (s *Svc) UpdateDBExt(c *CacheExt, outparam *bool) error {
	if outparam != nil {
		*outparam = true
	}
	db := s.cacheToCredsDBExt(c)
	s.l.Lock()
	// if the user did not specify a cluster uuid, use the one from the response
	if s.clusterUUID == "" {
		s.clusterUUID = db.clusterUUID
	}
	// if there is a cluster uuid, it needs to match the one already stored
	if db.clusterUUID != "" && s.clusterUUID != db.clusterUUID {
		db = nil
	}
	updateDBLocked(s, db)
	s.l.Unlock()
	return nil
}

func (s *Svc) Heartbeat(Void, outparam *Void) error {
	if outparam != nil {
		*outparam = nil
	}
	s.l.Lock()
	if s.db != nil {
		s.db.lastHeard = time.Now()
	}
	s.l.Unlock()
	return nil
}

func updateCacheSize(s *Svc, db *credsDB) {
	if s.db == nil {
		return
	}
	if s.db.cacheConfig != db.cacheConfig {
		if s.uuidCache.cache != nil {
			s.uuidCache.cache.UpdateSize(db.cacheConfig.UuidCacheSize)
		}
		if s.userBktsCache.cache != nil {
			s.userBktsCache.cache.UpdateSize(db.cacheConfig.UserBktsCacheSize)
		}
		if s.upCache.cache != nil {
			s.upCache.cache.UpdateSize(db.cacheConfig.UpCacheSize)
		}
		if s.authCache != nil {
			s.authCache.UpdateSize(db.cacheConfig.AuthCacheSize)
		}
		if s.clientCertCache != nil {
			s.clientCertCache.UpdateSize(db.cacheConfig.ClientCertCacheSize)
		}
		if s.crlCache != nil {
			s.crlCache.UpdateSize(db.cacheConfig.CRLCacheSize)
		}
	}
}

// UpdateDB is a revrpc method that is used by ns_server update cbauth
// state.
func (s *Svc) UpdateDB(c *Cache, outparam *bool) error {
	if outparam != nil {
		*outparam = true
	}
	// BUG(alk): consider some kind of CAS later
	db := cacheToCredsDB(c)
	s.l.Lock()
	cfgChanges := s.needConfigRefresh(db)
	updateCacheSize(s, db)
	updateDBLocked(s, db)
	s.l.Unlock()
	if cfgChanges != 0 {
		s.tlsNotifier.notifyTLSChange()
		s.cfgChangeNotifier.notifyCfgChange(cfgChanges)
	}
	return nil
}

func RegisterEncryptionKeysCallbacks(s *Svc, refreshKeysCallback RefreshKeysCallback, getInUseKeysCallback GetInUseKeysCallback, dropKeysCallback DropKeysCallback, synchronizeKeyFilesCallback SynchronizeKeyFilesCallback) error {
	s.l.Lock()
	if s.keysDb.refreshKeysCallback != nil {
		s.l.Unlock()
		return ErrCallbackAlreadyRegistered
	}
	s.keysDb.refreshKeysCallback = refreshKeysCallback
	s.keysDb.dropKeysCallback = dropKeysCallback
	s.keysDb.getInUseKeysCallback = getInUseKeysCallback
	s.keysDb.synchronizeKeyFilesCallback = synchronizeKeyFilesCallback

	if s.keysDb.registerKeysCh != nil {
		close(s.keysDb.registerKeysCh)
		s.keysDb.registerKeysCh = nil
	}
	s.l.Unlock()
	return nil
}

func (s *Svc) UpdateKeysDB(c *KeysCache, outparam *Void) error {
	if outparam != nil {
		*outparam = nil
	}
	key, err := normalizedKeyDataType(c.DataType)
	if err != nil {
		return err
	}
	if err := waitCallbacksRegistered(s); err != nil {
		return err
	}
	s.l.Lock()
	if s.keysDb.encrKeys == nil {
		s.keysDb.encrKeys = make(map[KeyDataType]*EncrKeysInfo)
	}
	updateKeysDBLocked(s.keysDb.encrKeys, key, c)
	// callback can't be null because waitCallbacksRegistered is called above
	callback := s.keysDb.refreshKeysCallback
	if s.keysDb.updateKeysCh != nil {
		// Signal all waiting GetEncryptionKeysBlocking calls
		close(s.keysDb.updateKeysCh)
		s.keysDb.updateKeysCh = nil // Reset for next time
	}
	s.l.Unlock()

	return callback(key)
}

func (s *Svc) GetInUseKeys(c *KeyDataType, outparam *[]string) error {
	if outparam != nil {
		if err := waitCallbacksRegistered(s); err != nil {
			return err
		}
		key, err := normalizedKeyDataType(*c)
		if err != nil {
			return err
		}
		s.l.RLock()
		// callback can't be null because waitCallbacksRegistered is called above
		callback := s.keysDb.getInUseKeysCallback
		// The check has to be per data type. The map is allocated by the first
		// UpdateKeysDB for any data type, so a non-empty map says nothing about
		// this one. Reporting the keys as set while they are missing sends the
		// caller into the service callback, which then blocks priming this data
		// type until its context expires.
		keysInitialized := s.keysDb.encrKeys != nil && s.keysDb.encrKeys[key] != nil
		s.l.RUnlock()
		if !keysInitialized {
			return errors.New("keys-not-set")
		}
		res, err := callback(*c)
		if err != nil {
			return err
		}
		*outparam = res
	}
	return nil
}

func (s *Svc) SynchronizeKeyFiles(c *KeyDataType, outparam *Void) error {
	if outparam != nil {
		*outparam = nil
	}
	if err := waitCallbacksRegistered(s); err != nil {
		return err
	}
	s.l.RLock()
	callback := s.keysDb.synchronizeKeyFilesCallback
	s.l.RUnlock()

	if callback == nil {
		// If no callback is registered, assume the service doesn't store
		// data externally, so synchronization is not needed
		return nil
	}

	return callback(*c)
}

func (s *Svc) DropKeys(c *DropKeysData, outparam *Void) error {
	if outparam != nil {
		*outparam = nil
	}
	if err := waitCallbacksRegistered(s); err != nil {
		return err
	}
	s.l.RLock()
	// callback can't be null because waitCallbacksRegistered is called above
	callback := s.keysDb.dropKeysCallback
	s.l.RUnlock()
	callback(c.DataType, c.Keys)
	return nil
}

func updateKeysDBLocked(encrKeys map[KeyDataType]*EncrKeysInfo, key KeyDataType, c *KeysCache) {
	new := &EncrKeysInfo{
		ActiveKeyId:       c.ActiveKeyId,
		Keys:              c.Keys,
		UnavailableKeyIds: c.UnavailableKeyIds,
		Path:              c.Path,
	}
	encrKeys[key] = new
}

func waitCallbacksRegistered(s *Svc) error {
	// In most cases the callback is already registered so no need in RW lock
	s.l.RLock()
	if s.keysDb.refreshKeysCallback != nil {
		s.l.RUnlock()
		return nil
	}
	s.l.RUnlock()

	// Rare case: callback is not registered yet, so we should wait
	s.l.Lock()
	if s.keysDb.refreshKeysCallback != nil {
		s.l.Unlock()
		return nil
	}

	if s.keysDb.registerKeysCh == nil {
		s.keysDb.registerKeysCh = make(chan struct{})
	}
	ch := s.keysDb.registerKeysCh
	s.l.Unlock()

	select {
	case <-ch:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("no callback registered")
	}
}

func GetEncryptionKeys(s *Svc, t KeyDataType) (*EncrKeysInfo, error) {
	res, _, err := fetchEncrKeysInfo(s, t, false)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, ErrKeysNotAvailable
	}
	return res, nil
}

func normalizedKeyDataType(key KeyDataType) (KeyDataType, error) {
	bucketUUID := key.BucketUUID
	if key.TypeName != "bucket" && key.TypeName != "service_bucket" {
		bucketUUID = ""
	}
	switch key.TypeName {
	case "bucket":
		if bucketUUID == "" {
			return KeyDataType{}, fmt.Errorf("bucket uuid is required for bucket key type")
		}
	case "service_bucket":
		if bucketUUID == "" {
			return KeyDataType{}, fmt.Errorf("bucket uuid is required for service_bucket key type")
		}
	case "config":
	case "log":
	case "audit":
	case "other":
	default:
		return KeyDataType{}, fmt.Errorf("invalid key type: %s", key.TypeName)
	}
	return KeyDataType{TypeName: key.TypeName, BucketUUID: bucketUUID}, nil
}

// GetEncryptionKeysBlocking blocks until UpdateKeysDB is called and the specific
// keys are available, or the context is cancelled/times out.
func GetEncryptionKeysBlocking(ctx context.Context, s *Svc, t KeyDataType) (*EncrKeysInfo, error) {

	for {
		// First try to get the keys immediately
		res, updateKeysCh, err := fetchEncrKeysInfo(s, t, true)
		if err != nil {
			return nil, err
		}
		if res != nil {
			return res, nil
		}

		// Wait for the channel to be closed (UpdateKeysDB called)
		select {
		case <-updateKeysCh:
			// UpdateKeysDB was called, loop back to check keys again
			continue
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func KeysDropComplete(s *Svc, dataType KeyDataType, dropErr error) error {
	db := fetchDB(s)
	if db == nil {
		return staleError(s)
	}

	s.semaphore.wait()
	defer s.semaphore.signal()

	description := ""
	if dropErr != nil {
		description = dropErr.Error()
	}
	body := struct {
		Type        string `json:"type"`
		BucketUUID  string `json:"bucketUUID"`
		Success     bool   `json:"success"`
		Description string `json:"description"`
	}{
		Type:        dataType.TypeName,
		BucketUUID:  dataType.BucketUUID,
		Success:     dropErr == nil,
		Description: description,
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}

	req, err := http.NewRequest("POST", db.keysDropCompleteURL, bytes.NewReader(bodyBytes))
	if err != nil {
		panic(err)
	}

	if len(db.specialPasswords) > 0 {
		req.SetBasicAuth(db.specialUser, db.specialPasswords[0])
	}

	req.Header.Set("User-Agent", userAgent)

	hresp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}

	defer hresp.Body.Close()
	defer io.Copy(io.Discard, hresp.Body)

	if hresp.StatusCode != 204 {
		err = fmt.Errorf("POST %s returned %d. Expected 204. Body: %s", db.keysDropCompleteURL, hresp.StatusCode, hresp.Body)
		return err
	}

	return nil
}

func ImportEncryptionKeys(s *Svc, dekPaths []string, dataType KeyDataType, timeout int) error {
	db := fetchDB(s)
	if db == nil {
		return staleError(s)
	}

	s.semaphore.wait()
	defer s.semaphore.signal()

	body := struct {
		Type       string   `json:"type"`
		BucketUUID string   `json:"bucketUUID,omitempty"`
		DekPaths   []string `json:"dekPaths"`
		Timeout    int      `json:"timeout"`
	}{
		Type:       dataType.TypeName,
		BucketUUID: dataType.BucketUUID,
		DekPaths:   dekPaths,
		Timeout:    timeout,
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}

	req, err := http.NewRequest("POST", db.importEncryptionKeysURL, bytes.NewReader(bodyBytes))
	if err != nil {
		panic(err)
	}

	if len(db.specialPasswords) > 0 {
		req.SetBasicAuth(db.specialUser, db.specialPasswords[0])
	}

	req.Header.Set("User-Agent", userAgent)

	hresp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}

	defer hresp.Body.Close()

	if hresp.StatusCode != 200 {
		bodyBytes, _ := io.ReadAll(hresp.Body)
		return fmt.Errorf("POST %s returned %d. Expected 200. Body: %s", db.importEncryptionKeysURL, hresp.StatusCode, string(bodyBytes))
	}

	io.Copy(io.Discard, hresp.Body)
	return nil
}

type CachesStats struct {
	CacheStats []CacheStats `json:"cacheStats"`
}

func (s *Svc) GetStats(Void, outparam *CachesStats) error {

	if outparam == nil {
		return nil
	}

	cacheStats := []CacheStats{}

	stats := getCacheStats("uuid_cache", s.uuidCache.cache)
	cacheStats = append(cacheStats, *stats)

	stats = getCacheStats("user_bkts_cache", s.userBktsCache.cache)
	cacheStats = append(cacheStats, *stats)

	stats = getCacheStats("up_cache", s.upCache.cache)
	cacheStats = append(cacheStats, *stats)

	stats = getCacheStats("auth_cache", s.authCache)
	cacheStats = append(cacheStats, *stats)

	stats = getCacheStats("client_cert_cache", s.clientCertCache)
	cacheStats = append(cacheStats, *stats)

	stats = getCacheStats("cbauth_crl_cache", s.crlCache)
	cacheStats = append(cacheStats, *stats)

	(*outparam).CacheStats = cacheStats

	return nil
}

// ResetSvc marks service's db as stale.
func ResetSvc(s *Svc, staleErr error) {
	if staleErr == nil {
		panic("staleErr must be non-nil")
	}
	s.l.Lock()
	s.staleErr = staleErr
	updateDBLocked(s, nil)
	s.l.Unlock()
}

func staleError(s *Svc) error {
	if s.db != nil {
		return errors.New("Didn't hear from server for a while")
	}
	if s.staleErr == nil {
		panic("impossible Svc state where staleErr is nil!")
	}
	return s.staleErr
}

// NewSVC constructs Svc instance. Period is initial period of time
// where attempts to access stale DB won't cause DBStaleError responses,
// but service will instead wait for UpdateDB call.
func NewSVC(period time.Duration, staleErr error) *Svc {
	return NewSVCForTest(period, staleErr, func(period time.Duration, freshChan chan struct{}, body func()) {
		time.AfterFunc(period, body)
	})
}

// NewSVCForTest constructs Svc instance.
func NewSVCForTest(period time.Duration, staleErr error, waitfn func(time.Duration, chan struct{}, func())) *Svc {
	if staleErr == nil {
		panic("staleErr must be non-nil")
	}

	s := &Svc{
		staleErr:          staleErr,
		semaphore:         make(semaphore, 10),
		tlsNotifier:       newTLSNotifier(),
		cfgChangeNotifier: newCfgChangeNotifier(),
		heartbeatInterval: 0,
		heartbeatWait:     0,
	}

	// Initialize the updateKeysCh for blocking GetEncryptionKeys
	s.keysDb.updateKeysCh = nil

	dt, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		panic("http.DefaultTransport not an *http.Transport")
	}
	tr := &http.Transport{
		Proxy:                 dt.Proxy,
		DialContext:           dt.DialContext,
		MaxIdleConns:          dt.MaxIdleConns,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       dt.IdleConnTimeout,
		ExpectContinueTimeout: dt.ExpectContinueTimeout,
	}
	SetTransport(s, tr)

	if period != time.Duration(0) {
		s.freshChan = make(chan struct{})
		waitfn(period, s.freshChan, func() {
			s.l.Lock()
			if s.freshChan != nil {
				close(s.freshChan)
				s.freshChan = nil
			}
			s.l.Unlock()
		})
	}

	go s.tlsNotifier.loop()
	go s.cfgChangeNotifier.loop()
	return s
}

// SetTransport allows to change RoundTripper for Svc
func SetTransport(s *Svc, rt http.RoundTripper) {
	s.httpClient = &http.Client{Transport: rt}
}

func (s *Svc) SetConnectInfo(hostport, user, password string,
	heartbeatInterval, heartbeatWait int) {
	s.hostport = hostport
	s.user = user
	s.password = password
	s.heartbeatInterval = heartbeatInterval
	s.heartbeatWait = heartbeatWait
}

func (s *Svc) buildUrl(uri string) string {
	return "http://" + s.hostport + uri
}

func (s *Svc) needConfigRefresh(db *credsDB) uint64 {
	var changes uint64 = 0
	if s.db == nil {
		return _MAX_CFG_CHANGE_FLAGS - 1
	}

	if s.serverTLSSettingsChanged(db) {
		changes |= CFG_CHANGE_CERTS_TLSCONFIG
	}

	if s.clientTLSSettingsChanged(db) {
		changes |= CFG_CHANGE_CLIENT_CERTS_TLSCONFIG
	}

	if s.db.clusterEncryptionConfig != db.clusterEncryptionConfig {
		changes |= CFG_CHANGE_CLUSTER_ENCRYPTION
	}

	if s.guardrailStatusesChanged(db) {
		changes |= CFG_CHANGE_GUARDRAIL_STATUSES
	}

	if s.crlSettingsChanged(db) {
		changes |= CFG_CHANGE_CRL
	}

	return changes
}

func (s *Svc) serverTLSSettingsChanged(db *credsDB) bool {
	return s.db.certVersion != db.certVersion ||
		s.db.tlsConfig.MinVersion != db.tlsConfig.MinVersion ||
		!reflect.DeepEqual(s.db.tlsConfig.CipherSuites,
			db.tlsConfig.CipherSuites) ||
		s.db.tlsConfig.PreferServerCipherSuites !=
			db.tlsConfig.PreferServerCipherSuites ||
		s.db.tlsConfig.ClientAuthType != db.tlsConfig.ClientAuthType ||
		!reflect.DeepEqual(s.db.tlsConfig.PrivateKeyPassphrase,
			db.tlsConfig.PrivateKeyPassphrase)
}

func (s *Svc) clientTLSSettingsChanged(db *credsDB) bool {
	return s.db.clientCertVersion != db.clientCertVersion ||
		s.db.tlsConfig.ShouldClientsUseClientCert !=
			db.tlsConfig.ShouldClientsUseClientCert ||
		!reflect.DeepEqual(s.db.tlsConfig.ClientPrivateKeyPassphrase,
			db.tlsConfig.ClientPrivateKeyPassphrase)
}

func (s *Svc) guardrailStatusesChanged(db *credsDB) bool {
	return !reflect.DeepEqual(s.db.guardrailStatuses,
		db.guardrailStatuses)
}

func (s *Svc) crlSettingsChanged(db *credsDB) bool {
	return s.db.tlsConfig.crlVersion != db.tlsConfig.crlVersion
}

func fetchDB(s *Svc) *credsDB {
	s.l.RLock()
	db := s.db
	c := s.freshChan
	s.l.RUnlock()

	if db != nil || c == nil {
		return s.ifNotExpired(db)
	}

	// if db is stale try to wait a bit
	<-c
	// double receive doesn't change anything from correctness
	// standpoint (we close channel), but helps a lot for tests
	<-c
	s.l.RLock()
	db = s.db
	s.l.RUnlock()

	return s.ifNotExpired(db)
}

func (s *Svc) ifNotExpired(db *credsDB) *credsDB {
	if db != nil && s.heartbeatInterval != 0 &&
		int(time.Since(db.lastHeard).Seconds()) > s.heartbeatWait {
		return nil
	}

	return db
}

func fetchEncrKeysInfo(s *Svc, t KeyDataType, needWaitCh bool) (*EncrKeysInfo, chan struct{}, error) {
	normalizedType, err := normalizedKeyDataType(t)
	if err != nil {
		return nil, nil, err
	}
	s.l.Lock() // Can't use RLock because we need to create the update channel if it doesn't exist
	defer s.l.Unlock()

	if s.keysDb.encrKeys != nil {
		if keysInfo := s.keysDb.encrKeys[normalizedType]; keysInfo != nil {
			return keysInfo, nil, nil
		}
	}

	if needWaitCh {
		if s.keysDb.updateKeysCh == nil {
			s.keysDb.updateKeysCh = make(chan struct{})
		}
		return nil, s.keysDb.updateKeysCh, nil
	}

	return nil, nil, nil
}

const tokenHeader = "ns-server-ui"

// IsAuthTokenPresent returns true iff ns_server's ui token header
// ("ns-server-ui") is set to "yes". UI is using that header to
// indicate that request is using so called token auth.
func IsAuthTokenPresent(Hdr httpreq.HttpHeader) bool {
	return Hdr.Get(tokenHeader) == "yes"
}

func IsJwtPresent(Hdr httpreq.HttpHeader) bool {
	authHeader := Hdr.Get("Authorization")

	if strings.HasPrefix(authHeader, "Bearer ") {
		token := strings.TrimPrefix(authHeader, "Bearer ")
		return len(token) > 0
	}
	return false
}

func copyHeader(name string, from httpreq.HttpHeader, to http.Header) {
	if val := from.Get(name); val != "" {
		to.Set(name, val)
	}
}

func maybeSetClusterUUID(s *Svc, v *url.Values) {
	if s.clusterUUID != "" {
		v.Set("uuid", s.clusterUUID)
	}
}

func verifyPasswordOnServer(s *Svc, user, password string) (*CredsImpl, error) {
	req, err := http.NewRequest("GET", "http://host/", nil)
	if err != nil {
		panic("Must not happen: " + err.Error())
	}
	req.SetBasicAuth(user, password)
	return VerifyOnServer(s, req.Header)
}

// computeExpiryFromExtras parses the expiry value from extras string and
// converts it from Gregorian seconds to Unix epoch seconds.
func computeExpiryFromExtras(extras string) int64 {
	if extras == "" {
		return 0
	}
	pairs := strings.Split(extras, ";")
	for _, pair := range pairs {
		if strings.HasPrefix(pair, "expiry=") {
			raw := strings.TrimPrefix(pair, "expiry=")
			gSecs, err := strconv.ParseInt(raw, 10, 64)
			if err == nil {
				return gSecs - gregorianToUnixEpochSeconds
			}
		}
	}
	return 0
}

// VerifyOnBehalf authenticates http request with on behalf header
func VerifyOnBehalf(s *Svc, creds *CredsImpl, onBehalfUser,
	onBehalfDomain string, onBehalfExtras string) (*CredsImpl, error) {

	allowed, err := creds.IsAllowed(
		"cluster.admin.security.admin!impersonate")
	if err != nil {
		return nil, err
	}
	if allowed {
		var decodedExtras string
		if onBehalfExtras != "" {
			decoded, err := base64.StdEncoding.DecodeString(
				onBehalfExtras)
			if err != nil {
				return nil, fmt.Errorf("Failed to decode "+
					"extras: %v", err)
			}
			decodedExtras = string(decoded)
		}
		return &CredsImpl{
			name:   onBehalfUser,
			s:      s,
			domain: onBehalfDomain,
			extras: decodedExtras,
			expiry: computeExpiryFromExtras(decodedExtras)}, nil
	}
	return nil, ErrNoAuth
}

// VerifyOnServer authenticates http request by calling POST /_cbauth REST endpoint
func VerifyOnServer(s *Svc, reqHeaders httpreq.HttpHeader) (*CredsImpl, error) {
	db := fetchDB(s)
	if db == nil {
		return nil, staleError(s)
	}

	if s.db.authCheckURL == "" {
		return nil, ErrNoAuth
	}

	s.semaphore.wait()
	defer s.semaphore.signal()

	req, err := http.NewRequest("POST", db.authCheckURL, nil)
	if err != nil {
		panic(err)
	}

	keys := []string{tokenHeader, "ns-server-auth-token",
		"Cookie", "Authorization"}
	for _, key := range keys {
		copyHeader(key, reqHeaders, req.Header)
	}

	req.Header.Set("User-Agent", userAgent)

	rv, err := executeReqAndGetCreds(s, req)
	if err != nil {
		return nil, err
	}

	return rv, nil
}

func executeReqAndGetCreds(s *Svc, req *http.Request) (*CredsImpl, error) {
	v := url.Values{}
	maybeSetClusterUUID(s, &v)
	req.URL.RawQuery = v.Encode()

	hresp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer hresp.Body.Close()
	defer io.Copy(ioutil.Discard, hresp.Body)

	if hresp.StatusCode == 401 {
		return nil, ErrNoAuth
	}

	if hresp.StatusCode != 200 {
		err = fmt.Errorf("Expecting 200 or 401 from ns_server auth endpoint. Got: %s", hresp.Status)
		return nil, err
	}

	body, err := ioutil.ReadAll(hresp.Body)
	if err != nil {
		return nil, err
	}

	resp := struct {
		User   string `json:"user"`
		Domain string `json:"domain"`
		Extras string `json:"extras"`
	}{}
	err = json.Unmarshal(body, &resp)
	if err != nil {
		return nil, err
	}

	rv := CredsImpl{
		name:   resp.User,
		domain: resp.Domain,
		extras: resp.Extras,
		expiry: computeExpiryFromExtras(resp.Extras),
		s:      s,
	}
	return &rv, nil
}

type ReqCache struct {
	cache     *utils.Cache
	cacheOnce sync.Once
}

type CacheParams struct {
	cache *ReqCache
	key   interface{}
	size  int
}

type processResponse func(*http.Response) (interface{}, error)

type ReqParams struct {
	respCallback processResponse
	url          string
	user         string
	domain       string
	extras       string
	service      string
	permission   string
	audit        bool
}

func getFromServer(s *Svc, db *credsDB, params *ReqParams) (interface{}, error) {
	s.semaphore.wait()
	defer s.semaphore.signal()

	req, err := http.NewRequest("GET", params.url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", userAgent)

	if len(db.specialPasswords) > 0 {
		req.SetBasicAuth(db.specialUser, db.specialPasswords[0])
	}

	v := url.Values{}
	v.Set("user", params.user)
	v.Set("domain", params.domain)
	v.Set("audit", strconv.FormatBool(params.audit))
	if params.service != "" {
		v.Set("service", params.service)
	}
	if params.permission != "" {
		v.Set("permission", params.permission)
	}
	// extras contains "(groups=...;roles=...;)expiry=..." for JWT and SAML
	// authenticated users. This needs to be encoded in base64 because it
	// contains special characters.
	if params.extras != "" {
		encoded := base64.StdEncoding.EncodeToString([]byte(
			params.extras))
		v.Set("extras", encoded)
	}
	maybeSetClusterUUID(s, &v)
	req.URL.RawQuery = v.Encode()

	hresp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}

	defer hresp.Body.Close()
	defer io.Copy(ioutil.Discard, hresp.Body)

	val, err := params.respCallback(hresp)

	return val, err
}

// GET response callback for GetUserUuid
func processResponseUuid(resp *http.Response) (interface{}, error) {
	if resp.StatusCode == 200 {
		body, readErr := ioutil.ReadAll(resp.Body)
		if readErr != nil {
			return nil, fmt.Errorf("Unexpected readErr %v", readErr)
		}
		uuidResp := struct {
			User, Domain, Uuid string
		}{}
		jsonErr := json.Unmarshal(body, &uuidResp)
		if jsonErr != nil {
			return nil, fmt.Errorf("Unexpected json unmarshal error %v", jsonErr)
		}
		if uuidResp.Uuid == "" {
			return nil, ErrNoUuid
		}
		return uuidResp.Uuid, nil
	}

	return nil, fmt.Errorf("Unexpected return code %v", resp.StatusCode)
}

// GET response callback for GetUserBuckets
func processResponseUserBuckets(resp *http.Response) (interface{}, error) {
	var bucketAndPerms = []string{}

	if resp.StatusCode == 200 {
		body, readErr := ioutil.ReadAll(resp.Body)
		if readErr != nil {
			return nil, fmt.Errorf("Unexpected readErr %v", readErr)
		}
		jsonErr := json.Unmarshal(body, &bucketAndPerms)
		if jsonErr != nil {
			return nil, fmt.Errorf("Unexpected json unmarshal error %v", jsonErr)
		}
		return bucketAndPerms, nil
	}

	return nil, fmt.Errorf("Unexpected return code %v", resp.StatusCode)
}

// GET response callback for IsAllowed
func processResponsePermission(resp *http.Response) (interface{}, error) {
	switch resp.StatusCode {
	case 200:
		return true, nil
	case 401:
		return false, nil
	}

	return nil, fmt.Errorf("Unexpected return code %v", resp.StatusCode)
}

// Handles GetUserBuckets, GetUserUuid, IsAllowed GET requests
func handleGetRequest(s *Svc, db *credsDB, reqParams *ReqParams,
	cacheParams *CacheParams) (interface{}, error) {
	if cacheParams != nil {
		cacheParams.cache.cacheOnce.Do(
			func() {
				cacheParams.cache.cache = utils.NewCache(cacheParams.size)
			})

		cachedVal, found := cacheParams.cache.cache.Get(cacheParams.key)
		if found {
			return cachedVal, nil
		}
	}

	val, err := getFromServer(s, db, reqParams)
	if err == nil && cacheParams != nil {
		cacheParams.cache.cache.Add(cacheParams.key, val)
	}

	return val, err
}

type userUUID struct {
	version string
	user    string
	domain  string
}

func GetUserUuid(s *Svc, user, domain string) (string, error) {
	uuid := ""
	if domain != "local" {
		return uuid, ErrNoUuid
	}

	db := fetchDB(s)
	if db == nil {
		return uuid, staleError(s)
	}

	reqParams := &ReqParams{
		respCallback: processResponseUuid,
		url:          db.uuidCheckURL,
		user:         user,
		domain:       domain,
		audit:        true,
	}

	cacheSize := db.cacheConfig.UuidCacheSize
	if cacheSize == 0 {
		cacheSize = defaultUuidCacheSize
	}

	cacheParams := &CacheParams{
		cache: &s.uuidCache,
		key:   userUUID{db.userVersion, user, domain},
		size:  cacheSize,
	}

	val, err := handleGetRequest(s, db, reqParams, cacheParams)
	if err == nil {
		uuid = val.(string)
	}

	return uuid, err
}

type userBuckets struct {
	version string
	user    string
	domain  string
}

// cacheableDomain reports whether results for users of this domain can be
// cached. LDAP, JWT and SAML users all use the external domain. ns_server
// re-reads LDAP group membership periodically, but that does not change
// permissionsVersion. A cached LDAP result would therefore never expire.
// JWT and SAML users carry groups and roles in extras, which can differ
// between requests. So results for external users cannot be cached by user
// and domain alone.
func cacheableDomain(domain string) bool {
	return domain != "external"
}

func GetUserBuckets(s *Svc, user, domain, extras string) ([]string, error) {
	var bucketAndPerms = []string{}

	db := fetchDB(s)
	if db == nil {
		return bucketAndPerms, staleError(s)
	}

	reqParams := &ReqParams{
		respCallback: processResponseUserBuckets,
		url:          db.userBucketsURL,
		user:         user,
		domain:       domain,
		extras:       extras,
		audit:        true,
	}

	var cacheParams *CacheParams

	if cacheableDomain(domain) {
		cacheSize := db.cacheConfig.UserBktsCacheSize
		if cacheSize == 0 {
			cacheSize = defaultUserBktsCacheSize
		}

		cacheParams = &CacheParams{
			cache: &s.userBktsCache,
			key:   userBuckets{db.permissionsVersion, user, domain},
			size:  cacheSize,
		}
	}

	val, err := handleGetRequest(s, db, reqParams, cacheParams)
	if err == nil {
		bucketAndPerms = val.([]string)
	}

	return bucketAndPerms, err
}

type userPermission struct {
	version    string
	user       string
	domain     string
	permission string
}

func checkPermission(s *Svc, user, domain, extras, permission string, audit bool) (bool, error) {
	allowed := false

	db := fetchDB(s)
	if db == nil {
		return allowed, staleError(s)
	}

	reqParams := &ReqParams{
		respCallback: processResponsePermission,
		url:          db.permissionCheckURL,
		user:         user,
		domain:       domain,
		extras:       extras,
		permission:   permission,
		audit:        audit,
	}

	var cacheParams *CacheParams

	if cacheableDomain(domain) {
		cacheSize := db.cacheConfig.UpCacheSize
		if cacheSize == 0 {
			cacheSize = defaultUpCacheSize
		}

		cacheParams = &CacheParams{
			cache: &s.upCache,
			key:   userPermission{db.permissionsVersion, user, domain, permission},
			size:  cacheSize,
		}
	}

	val, err := handleGetRequest(s, db, reqParams, cacheParams)
	if err == nil {
		allowed = val.(bool)
	}

	return allowed, err
}

// Author identifies who created or last updated a credential.
type Author struct {
	User   string `json:"user"`
	Domain string `json:"domain"`
}

// URLWhitelist contains URL-level access restrictions inside a
// credential's guardrails.  Services must enforce these at runtime;
// ns_server does not.
type URLWhitelist struct {
	AllAccess      bool     `json:"allAccess,omitempty"`
	AllowedURLs    []string `json:"allowedUrls,omitempty"`
	DisallowedURLs []string `json:"disallowedUrls,omitempty"`
}

// CredentialGuardrails contains optional usage restrictions that services
// must enforce at runtime. ns_server enforces only AllowedServices;
// all other guardrails are the service's responsibility.
type CredentialGuardrails struct {
	AllowedServices []string      `json:"allowedServices,omitempty"`
	URLWhitelist    *URLWhitelist `json:"urlWhitelist,omitempty"`
}

// CredentialMeta holds the metadata returned for a credential.
// All timestamp fields are milliseconds since the Unix epoch.
type CredentialMeta struct {
	Description    string               `json:"description,omitempty"`
	Guardrails     CredentialGuardrails `json:"guardrails,omitempty"`
	CreatedAt      int64                `json:"createdAt"`
	CreatedBy      Author               `json:"createdBy"`
	UpdatedAt      int64                `json:"updatedAt,omitempty"`
	UpdatedBy      *Author              `json:"updatedBy,omitempty"`
	ExpiresAt      int64                `json:"expiresAt,omitempty"`
	PayloadVersion string               `json:"payloadVersion,omitempty"`
}

// ---------------------------------------------------------------------------
// Credential payload types – one per credential type in cb_credential_types.
// Field names and JSON tags match the camelCase wire format produced by
// cb_credential_types:export_fields/2.
// ---------------------------------------------------------------------------

// CredentialType represents the type of a stored credential.
type CredentialType string

const (
	CredentialTypeAWS                 CredentialType = "aws"
	CredentialTypeAWSInstanceMetadata CredentialType = "awsInstanceMetadata"
	CredentialTypeAzureShared         CredentialType = "azureShared"
	CredentialTypeAzureAD             CredentialType = "azureAd"
	CredentialTypeAzureSAS            CredentialType = "azureSas"
	CredentialTypeAzureManaged        CredentialType = "azureManaged"
	CredentialTypeGCP                 CredentialType = "gcp"
	CredentialTypeGCPADC              CredentialType = "gcpAdc"
	CredentialTypeHTTP                CredentialType = "http"
	CredentialTypeCouchbase           CredentialType = "couchbase"
)

// AWSPayload holds AWS S3 / S3-compatible credential fields.
type AWSPayload struct {
	AccessKeyID     string `json:"accessKeyId"`
	SecretAccessKey string `json:"secretAccessKey"`
	Region          string `json:"region"`
	Endpoint        string `json:"endpoint,omitempty"`
	SessionToken    string `json:"sessionToken,omitempty"`
}

// AWSInstanceMetadataPayload holds AWS instance metadata credential fields.
// The SDK authenticates via the EC2 instance metadata service, so no key
// material is stored.
type AWSInstanceMetadataPayload struct {
	Region   string `json:"region"`
	Endpoint string `json:"endpoint,omitempty"`
}

// AzureSharedPayload holds Azure Shared Key credential fields.
type AzureSharedPayload struct {
	AccountName string `json:"accountName"`
	AccountKey  string `json:"accountKey"`
	Endpoint    string `json:"endpoint,omitempty"`
}

// AzureADPayload holds Azure Active Directory credential fields.
// Exactly one of ClientSecret or Certificate is populated.
type AzureADPayload struct {
	ClientID     string `json:"clientId"`
	TenantID     string `json:"tenantId"`
	Endpoint     string `json:"endpoint,omitempty"`
	ClientSecret string `json:"clientSecret,omitempty"`
	Certificate  string `json:"certificate,omitempty"`
	CertPassword string `json:"certPassword,omitempty"`
}

// AzureSASPayload holds Azure Shared Access Signature credential fields.
type AzureSASPayload struct {
	AccountName           string `json:"accountName"`
	SharedAccessSignature string `json:"sharedAccessSignature"`
	Endpoint              string `json:"endpoint,omitempty"`
}

// AzureManagedPayload holds Azure Managed Identity credential fields.
type AzureManagedPayload struct {
	ManagedIdentityID string `json:"managedIdentityId,omitempty"`
	Endpoint          string `json:"endpoint,omitempty"`
}

// GCPPayload holds GCP credential fields for the consolidated "gcp" type.
// Exactly one authentication mode is populated per credential:
//   - Service-account mode: JSONCredentials is set (and optionally Region / Endpoint).
//   - HMAC mode: AccessKeyID + SecretAccessKey are set (and optionally Region / Endpoint).
type GCPPayload struct {
	// Service-account mode fields
	JSONCredentials string `json:"jsonCredentials,omitempty"`

	// HMAC mode fields
	AccessKeyID     string `json:"accessKeyId,omitempty"`
	SecretAccessKey string `json:"secretAccessKey,omitempty"`

	// Shared fields
	Region   string `json:"region,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

// GCPADCPayload holds GCP Application Default Credentials fields.  The SDK
// resolves credentials from the runtime environment (e.g. the GCE/GKE
// attached service account), so no key material is stored and there are no
// fields.
type GCPADCPayload struct {
}

// HTTPPayload holds generic HTTP credential fields.
type HTTPPayload struct {
	AuthScheme      string `json:"authScheme"` // "basic", "bearer", "mtls"
	Username        string `json:"username,omitempty"`
	Password        string `json:"password,omitempty"`
	HeaderName      string `json:"headerName,omitempty"`
	Token           string `json:"token,omitempty"`
	Certificate     string `json:"certificate,omitempty"`
	PrivateKey      string `json:"privateKey,omitempty"`
	Passphrase      string `json:"passphrase,omitempty"`
	RootCertificate string `json:"rootCertificate,omitempty"`
	SkipVerify      bool   `json:"skipVerify,omitempty"`
}

// CouchbasePayload holds Couchbase remote-cluster credential fields.
type CouchbasePayload struct {
	EncryptionType  string `json:"encryptionType"` // "none", "half", "full"
	Username        string `json:"username,omitempty"`
	Password        string `json:"password,omitempty"`
	Certificate     string `json:"certificate,omitempty"`
	PrivateKey      string `json:"privateKey,omitempty"`
	Passphrase      string `json:"passphrase,omitempty"`
	RootCertificate string `json:"rootCertificate,omitempty"`
}

// Credential is the full, decrypted credential returned by GetCredential.
// Exactly one of the type-specific payload fields will be non-nil,
// corresponding to the Type.
type Credential struct {
	ID            string         `json:"id"`
	Type          CredentialType `json:"type"`
	SchemaVersion int            `json:"schemaVersion"`
	Meta          CredentialMeta `json:"meta"`

	AWS                 *AWSPayload                 `json:"aws,omitempty"`
	AWSInstanceMetadata *AWSInstanceMetadataPayload `json:"awsInstanceMetadata,omitempty"`
	AzureShared         *AzureSharedPayload         `json:"azureShared,omitempty"`
	AzureAD             *AzureADPayload             `json:"azureAd,omitempty"`
	AzureSAS            *AzureSASPayload            `json:"azureSas,omitempty"`
	AzureManaged        *AzureManagedPayload        `json:"azureManaged,omitempty"`
	GCP                 *GCPPayload                 `json:"gcp,omitempty"`
	GCPADC              *GCPADCPayload              `json:"gcpAdc,omitempty"`
	HTTP                *HTTPPayload                `json:"http,omitempty"`
	Couchbase           *CouchbasePayload           `json:"couchbase,omitempty"`
}

// unmarshalCredentialFields decodes JSON-encoded fields into the appropriate
// typed payload struct for the given credential type.  Returns an error only
// if the JSON is malformed for the target struct.
func unmarshalCredentialFields(credType CredentialType, fieldsJSON []byte, cred *Credential) error {
	switch credType {
	case CredentialTypeAWS:
		cred.AWS = &AWSPayload{}
		return json.Unmarshal(fieldsJSON, cred.AWS)
	case CredentialTypeAWSInstanceMetadata:
		cred.AWSInstanceMetadata = &AWSInstanceMetadataPayload{}
		return json.Unmarshal(fieldsJSON, cred.AWSInstanceMetadata)
	case CredentialTypeAzureShared:
		cred.AzureShared = &AzureSharedPayload{}
		return json.Unmarshal(fieldsJSON, cred.AzureShared)
	case CredentialTypeAzureAD:
		cred.AzureAD = &AzureADPayload{}
		return json.Unmarshal(fieldsJSON, cred.AzureAD)
	case CredentialTypeAzureSAS:
		cred.AzureSAS = &AzureSASPayload{}
		return json.Unmarshal(fieldsJSON, cred.AzureSAS)
	case CredentialTypeAzureManaged:
		cred.AzureManaged = &AzureManagedPayload{}
		return json.Unmarshal(fieldsJSON, cred.AzureManaged)
	case CredentialTypeGCP:
		cred.GCP = &GCPPayload{}
		return json.Unmarshal(fieldsJSON, cred.GCP)
	case CredentialTypeGCPADC:
		cred.GCPADC = &GCPADCPayload{}
		return json.Unmarshal(fieldsJSON, cred.GCPADC)
	case CredentialTypeHTTP:
		cred.HTTP = &HTTPPayload{}
		return json.Unmarshal(fieldsJSON, cred.HTTP)
	case CredentialTypeCouchbase:
		cred.Couchbase = &CouchbasePayload{}
		return json.Unmarshal(fieldsJSON, cred.Couchbase)
	default:
		// Unknown type – leave all payload fields nil.  The caller still
		// has ID, Type, SchemaVersion and Meta available.
		return nil
	}
}

// processResponseCredential parses a GET /_cbauth/getCredential/<id> response.
// The wire format uses a generic "fields" key; this function promotes the
// fields into the strongly-typed payload field that matches the credential
// type (Option B interface).
func processResponseCredential(resp *http.Response) (interface{}, error) {
	if resp.StatusCode == 404 {
		return nil, ErrCredentialNotFound
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("getCredential: read body: %v", err)
	}

	// Handle error responses (non-200 status codes)
	if resp.StatusCode != 200 {
		var errResp struct {
			Error struct {
				Code   string `json:"code"`
				Reason string `json:"reason"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &errResp) == nil && errResp.Error.Code != "" {
			switch errResp.Error.Code {
			case "INSUFFICIENT_PERMISSIONS":
				return nil, ErrInsufficientPermissions
			case "SERVICE_GUARDRAIL_BLOCKED":
				return nil, ErrServiceGuardrailBlocked
			case "CREDENTIAL_EXPIRED":
				return nil, ErrStoredCredentialExpired
			case "UNSUPPORTED_SCHEMA_VERSION":
				return nil, ErrSchemaVersionUnsupported
			}
		}
		return nil, fmt.Errorf("unexpected status from getCredential: %s",
			resp.Status)
	}

	// First pass: decode everything except the type-specific fields.
	var raw struct {
		ID            string                 `json:"id"`
		Type          CredentialType         `json:"type"`
		SchemaVersion int                    `json:"schemaVersion"`
		Meta          CredentialMeta         `json:"meta"`
		Fields        map[string]interface{} `json:"fields"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("getCredential: unmarshal: %v", err)
	}

	cred := &Credential{
		ID:            raw.ID,
		Type:          raw.Type,
		SchemaVersion: raw.SchemaVersion,
		Meta:          raw.Meta,
	}

	// Second pass: re-marshal the generic fields map and decode it into
	// the concrete payload struct determined by the credential type.
	if raw.Fields != nil {
		fieldsJSON, err := json.Marshal(raw.Fields)
		if err != nil {
			return nil, fmt.Errorf("getCredential: re-marshal fields: %v", err)
		}
		if err := unmarshalCredentialFields(raw.Type, fieldsJSON, cred); err != nil {
			return nil, fmt.Errorf("getCredential: unmarshal %s fields: %v",
				raw.Type, err)
		}
	}

	return cred, nil
}

// GetCredential retrieves the decrypted, ready-to-use credential with the
// given id from ns_server via the /_cbauth/getCredential/<id> endpoint.
// The user/domain/extras identify the end-user on whose behalf the credential
// is being consumed; ns_server checks the consume RBAC permission against
// this identity (the same on-behalf-of pattern used by checkPermission,
// getUserBuckets, etc.).
// The returned Credential contains plaintext sensitive values; callers are
// responsible for wiping sensitive material after use.
func GetCredential(s *Svc, id, user, domain, extras string) (*Credential, error) {
	db := fetchDB(s)
	if db == nil {
		return nil, staleError(s)
	}

	if db.getCredentialBaseURL == "" {
		return nil, fmt.Errorf("getCredential: endpoint not available " +
			"(ns_server may be an older version)")
	}

	// Build the URL: <base>/<url-path-escaped id>
	// The id may contain '/' characters (e.g. "backup/aws/prod"), so we
	// escape each segment individually.
	segments := strings.Split(id, "/")
	escaped := make([]string, len(segments))
	for i, seg := range segments {
		escaped[i] = url.PathEscape(seg)
	}
	credURL := db.getCredentialBaseURL + "/" + strings.Join(escaped, "/")

	s.semaphore.wait()
	defer s.semaphore.signal()

	req, err := http.NewRequest("GET", credURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if len(db.specialPasswords) > 0 {
		req.SetBasicAuth(db.specialUser, db.specialPasswords[0])
	}

	v := url.Values{}
	v.Set("user", user)
	v.Set("domain", domain)
	if extras != "" {
		encoded := base64.StdEncoding.EncodeToString([]byte(extras))
		v.Set("extras", encoded)
	}
	maybeSetClusterUUID(s, &v)
	req.URL.RawQuery = v.Encode()

	hresp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer hresp.Body.Close()
	defer io.Copy(io.Discard, hresp.Body)

	val, err := processResponseCredential(hresp)
	if err != nil {
		return nil, err
	}
	return val.(*Credential), nil
}

type userPassword struct {
	version  string
	user     string
	password string
}

type userIdentity struct {
	user   string
	domain string
}

// VerifyPassword verifies given user/password creds against cbauth
// password database. Returns nil, nil if given creds are not
// recognised at all.
func VerifyPassword(s *Svc, user, password string) (*CredsImpl, error) {
	db := fetchDB(s)
	if db == nil {
		return nil, staleError(s)
	}

	if verifySpecialCreds(db, user, password) {
		return &CredsImpl{
			name:   user,
			s:      s,
			domain: "admin"}, nil
	}

	cacheSize := db.cacheConfig.AuthCacheSize
	if cacheSize == 0 {
		cacheSize = defaultAuthCacheSize
	}

	s.authCacheOnce.Do(func() { s.authCache = utils.NewCache(cacheSize) })

	key := userPassword{db.authVersion, user, password}

	id, found := s.authCache.Get(key)
	if found {
		identity := id.(userIdentity)
		return &CredsImpl{
			name:   identity.user,
			s:      s,
			domain: identity.domain}, nil
	}

	rv, err := verifyPasswordOnServer(s, user, password)
	if err != nil {
		return nil, err
	}

	if rv.domain == "admin" || rv.domain == "local" ||
		rv.domain == "stats_reader" {
		s.authCache.Add(key, userIdentity{user: rv.name, domain: rv.domain})
	}
	return rv, nil
}

// GetCreds returns service password for given host and port
// together with memcached admin name and http special user.
// Or "", "", "", nil if host/port represents unknown service.
func GetCreds(s *Svc, host string, port int) (memcachedUser, user, pwd string, err error) {
	db := fetchDB(s)
	if db == nil {
		return "", "", "", staleError(s)
	}
	for _, n := range db.nodes {
		memcachedUser, pwd = getMemcachedCreds(n, host, port)
		if memcachedUser != "" {
			user = db.specialUser
			return
		}
	}
	return
}

// RegisterTLSRefreshCallback registers callback for refreshing TLS config
func RegisterTLSRefreshCallback(s *Svc, callback TLSRefreshCallback) error {
	return s.tlsNotifier.registerCallback(callback)
}

// RegisterConfigRefreshCallback registers callback for refreshing SSL certs
// or TLS config.
func RegisterConfigRefreshCallback(s *Svc, cb ConfigRefreshCallback) error {
	return s.cfgChangeNotifier.registerCallback(cb)
}

// GetClientCertAuthType returns TLS cert type
func GetClientCertAuthType(s *Svc) (tls.ClientAuthType, error) {
	db := fetchDB(s)
	if db == nil {
		return tls.NoClientCert, staleError(s)
	}

	return db.tlsConfig.ClientAuthType, nil
}

// GetClusterEncryptionConfig returns if cross node communication needs to be
// encrypted and if non-SSL ports need to be disabled.
func GetClusterEncryptionConfig(s *Svc) (ClusterEncryptionConfig, error) {
	db := fetchDB(s)
	if db == nil {
		return ClusterEncryptionConfig{}, staleError(s)
	}

	return db.clusterEncryptionConfig, nil
}

// GetGuardrailStatuses returns guardrail statuses.
func GetGuardrailStatuses(s *Svc) ([]GuardrailStatus, error) {
	db := fetchDB(s)
	if db == nil {
		return []GuardrailStatus{}, staleError(s)
	}
	return db.guardrailStatuses, nil
}

// crlStatus is one entry in ns_server's CRLsValidate response. Expiration is an
// ISO8601 timestamp until which the verdict may be cached, or nil (JSON null)
// meaning the verdict never expires.
type crlStatus struct {
	Status     string  `json:"status"`
	Subject    string  `json:"subject,omitempty"`
	Details    string  `json:"details,omitempty"`
	Expiration *string `json:"expiration"`
}

// crlCacheKey identifies a cached CRL verdict. version is db.tlsConfig.crlVersion
// so that any CRL configuration change (which bumps the version) automatically
// invalidates all previously cached verdicts, matching how the other cbauth
// caches key on a config version.
type crlCacheKey struct {
	version int
	scope   CRLScope
	hash    string // sha256 over the DER-encoded certificate chain
}

// crlCacheEntry is a cached CRL verdict. err is the exact error returned to the
// caller (nil means all certificates are valid). The verdict may be served from
// cache until expiresAt, unless neverExpires is set.
type crlCacheEntry struct {
	err          error
	expiresAt    time.Time
	neverExpires bool
}

// crlFailedTTL bounds how long a "failed" (or unknown) verdict is cached.
// Failures are often transient (e.g. a CRL that momentarily can't be fetched),
// so they are cached only briefly regardless of the expiration ns_server
// returns.
const crlFailedTTL = time.Second

// CRLsValidate checks certificate revocation status against ns_server's CRL
// endpoint. It is intended to be called from a tls.Config.VerifyPeerCertificate
// callback. scope determines which CRL policy (clientAuth or nodeToNode) governs
// the check.
//
// Verdicts are cached (keyed by the CRL version, scope and certificate chain)
// so repeated checks of the same chain don't contact ns_server. Each cached
// verdict is honored only until the expiration ns_server returns for it.
//
// A peer that presented no certificate always passes; the policy for scope is
// only consulted for a peer that did present one. Beyond that it returns nil
// without contacting ns_server when the policy for scope is disabled.
func CRLsValidate(s *Svc, rawCerts [][]byte, verifiedChains [][]*x509.Certificate, scope CRLScope) error {
	// When cbauth loses its connection to ns_server the db goes
	// stale, and crypto/tls calls this for every client presenting no
	// certificate. Those have nothing to verify, so they must keep working -
	// hence the check comes before the staleness one below. A peer that did
	// present a certificate fails there instead: its revocation status cannot
	// be established while the db is stale.
	if len(rawCerts) == 0 {
		return nil
	}

	db := fetchDB(s)
	if db == nil {
		return staleError(s)
	}

	policy, err := db.tlsConfig.CRLPolicyPerScope.forScope(scope)
	if err != nil {
		return fmt.Errorf("CRLsValidate: %w", err)
	}
	if policy == CRLPolicyDisabled {
		return nil
	}

	if db.crlsValidateURL == "" {
		return fmt.Errorf("CRLsValidate: endpoint not configured")
	}

	cacheSize := db.cacheConfig.CRLCacheSize
	if cacheSize == 0 {
		cacheSize = defaultCRLCacheSize
	}
	s.crlCacheOnce.Do(func() { s.crlCache = utils.NewCache(cacheSize) })

	key := crlCacheKey{
		version: db.tlsConfig.crlVersion,
		scope:   scope,
		hash:    hashCertChain(rawCerts),
	}

	if val, found := s.crlCache.Get(key); found {
		entry := val.(crlCacheEntry)
		if entry.neverExpires || time.Now().Before(entry.expiresAt) {
			return entry.err
		}
		// Expired: fall through, re-query and refresh the entry via Set.
	}

	statuses, err := crlsValidateRequest(s, db, rawCerts, scope)
	if err != nil {
		// Transport/HTTP/decode errors are not cached; retry next call.
		return err
	}

	entry, cache := crlVerdict(statuses)
	if cache {
		s.crlCache.Set(key, entry)
	}
	return entry.err
}

// hashCertChain returns a stable content hash of a raw certificate chain, used
// as part of the CRL cache key. Each certificate is length-prefixed so that
// distinct chains cannot produce the same hash by concatenation. sha256 is used
// (rather than a weaker digest) so a revoked chain cannot be substituted for
// another chain with a colliding hash.
func hashCertChain(rawCerts [][]byte) string {
	h := sha256.New()
	var lenBuf [8]byte
	for _, c := range rawCerts {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(c)))
		h.Write(lenBuf[:])
		h.Write(c)
	}
	return string(h.Sum(nil))
}

// crlsValidateRequest performs the ns_server CRL validation call and returns the
// per-certificate statuses. Errors returned here are transport/protocol errors
// that must not be cached.
func crlsValidateRequest(s *Svc, db *credsDB, rawCerts [][]byte, scope CRLScope) ([]crlStatus, error) {
	encodedCerts := make([]string, len(rawCerts))
	for i, raw := range rawCerts {
		encodedCerts[i] = base64.StdEncoding.EncodeToString(raw)
	}

	reqBody := struct {
		Certs []string `json:"certs"`
		Scope CRLScope `json:"scope"`
	}{
		Certs: encodedCerts,
		Scope: scope,
	}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("CRLsValidate: failed to marshal request: %w", err)
	}

	s.semaphore.wait()
	defer s.semaphore.signal()

	req, err := http.NewRequest("POST", db.crlsValidateURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("CRLsValidate: failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if len(db.specialPasswords) > 0 {
		req.SetBasicAuth(db.specialUser, db.specialPasswords[0])
	}

	v := url.Values{}
	maybeSetClusterUUID(s, &v)
	req.URL.RawQuery = v.Encode()

	hresp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("CRLsValidate: request failed: %w", err)
	}
	defer hresp.Body.Close()
	defer io.Copy(io.Discard, hresp.Body)

	if hresp.StatusCode != 200 {
		return nil, fmt.Errorf("CRLsValidate: unexpected status %s", hresp.Status)
	}

	var resp struct {
		Statuses []crlStatus `json:"statuses"`
	}
	if err := json.NewDecoder(hresp.Body).Decode(&resp); err != nil {
		return nil, fmt.Errorf(
			"CRLsValidate: failed to decode response: %w", err)
	}

	if len(resp.Statuses) != len(rawCerts) {
		return nil, fmt.Errorf(
			"CRLsValidate: response status count %d does not match "+
				"requested cert count %d",
			len(resp.Statuses), len(rawCerts))
	}

	return resp.Statuses, nil
}

// crlVerdict turns ns_server's per-certificate statuses into a single cacheable
// verdict. It mirrors the fail-on-first-non-valid semantics of the endpoint: the
// returned error corresponds to the first non-valid certificate, or nil if all
// certificates are valid. The bool result reports whether the verdict should be
// cached (false when an expiration was present but unparseable).
func crlVerdict(statuses []crlStatus) (crlCacheEntry, bool) {
	for i, st := range statuses {
		cert := fmt.Sprintf("cert %d", i)
		if st.Subject != "" {
			cert = st.Subject
		}
		switch st.Status {
		case "valid":
			continue
		case "revoked":
			return cacheableVerdict(
				fmt.Errorf("CRLsValidate: %s is revoked: %s",
					cert, st.Details), st.Expiration)
		case "undetermined":
			return cacheableVerdict(
				fmt.Errorf("CRLsValidate: %s status undetermined: %s",
					cert, st.Details), st.Expiration)
		case "failed":
			return crlCacheEntry{
				err: fmt.Errorf("CRLsValidate: %s check failed: %s",
					cert, st.Details),
				expiresAt: time.Now().Add(crlFailedTTL),
			}, true
		default:
			return crlCacheEntry{
				err: fmt.Errorf("CRLsValidate: %s unknown status %q",
					cert, st.Status),
				expiresAt: time.Now().Add(crlFailedTTL),
			}, true
		}
	}

	// All certificates valid: the verdict is trustworthy only until the
	// earliest per-certificate expiration.
	minExp := time.Time{}
	haveExp := false
	for _, st := range statuses {
		t, kind := parseCRLExpiration(st.Expiration)
		switch kind {
		case crlExpiresInvalid:
			return crlCacheEntry{}, false
		case crlExpiresAt:
			if !haveExp || t.Before(minExp) {
				minExp = t
				haveExp = true
			}
		}
	}
	if haveExp {
		return crlCacheEntry{expiresAt: minExp}, true
	}
	return crlCacheEntry{neverExpires: true}, true
}

// cacheableVerdict builds a cache entry for a non-valid but cacheable verdict
// (revoked/undetermined), honoring the returned expiration. A nil expiration
// (JSON null) means the verdict never expires; an unparseable one means the
// verdict must not be cached.
func cacheableVerdict(err error, expiration *string) (crlCacheEntry, bool) {
	t, kind := parseCRLExpiration(expiration)
	switch kind {
	case crlExpiresNever:
		return crlCacheEntry{err: err, neverExpires: true}, true
	case crlExpiresAt:
		return crlCacheEntry{err: err, expiresAt: t}, true
	default:
		return crlCacheEntry{err: err}, false
	}
}

type crlExpiryKind int

const (
	crlExpiresAt crlExpiryKind = iota
	crlExpiresNever
	crlExpiresInvalid
)

// parseCRLExpiration interprets the expiration field of a CRL status: nil (JSON
// null) means "never expires", a valid ISO8601/RFC3339 timestamp yields that
// time, and anything else is reported as invalid.
func parseCRLExpiration(expiration *string) (time.Time, crlExpiryKind) {
	if expiration == nil {
		return time.Time{}, crlExpiresNever
	}
	t, err := time.Parse(time.RFC3339, *expiration)
	if err != nil {
		return time.Time{}, crlExpiresInvalid
	}
	return t, crlExpiresAt
}

func importTLSConfig(cfg *tlsConfigImport, ClientCertAuthState string) TLSConfig {
	return TLSConfig{
		MinVersion:               minTLSVersion(cfg.MinTLSVersion),
		CipherSuites:             append([]uint16{}, cfg.Ciphers...),
		CipherSuiteNames:         append([]string{}, cfg.CipherNames...),
		CipherSuiteOpenSSLNames:  append([]string{}, cfg.CipherOpenSSLNames...),
		PreferServerCipherSuites: cfg.CipherOrder,
		ClientAuthType:           getAuthType(ClientCertAuthState),
		ShouldClientsUseClientCert: ClientCertAuthState == "hybrid" ||
			ClientCertAuthState == "mandatory",
		present:                    cfg.Present,
		PrivateKeyPassphrase:       cfg.PrivateKeyPassphrase,
		ClientPrivateKeyPassphrase: cfg.ClientPrivateKeyPassphrase,
		CRLPolicyPerScope:          cfg.CRLPolicyPerScope,
		crlVersion:                 cfg.CRLVersion,
	}
}

// GetTLSConfig returns current tls config that contains cipher suites,
// min TLS version, etc.
func GetTLSConfig(s *Svc) (TLSConfig, error) {
	db := fetchDB(s)
	if db == nil {
		return TLSConfig{}, staleError(s)
	}
	if !db.tlsConfig.present {
		return TLSConfig{}, fmt.Errorf("TLSConfig is not present for this service")
	}
	return db.tlsConfig, nil
}

func minTLSVersion(str string) uint16 {
	switch strings.ToLower(str) {
	case "tlsv1":
		return tls.VersionTLS10
	case "tlsv1.1":
		return tls.VersionTLS11
	case "tlsv1.2":
		return tls.VersionTLS12
	case "tlsv1.3":
		// return tls.VersionTLS13
		// Ideally we want the code above but then cbauth gets compiled with
		// multiple versions of GO so we cannot rely on the const
		// VersionTLS13 to be present.
		return 0x0304
	default:
		return tls.VersionTLS12
	}
}

func getAuthType(state string) tls.ClientAuthType {
	if state == "enable" || state == "hybrid" {
		return tls.VerifyClientCertIfGiven
	} else if state == "mandatory" {
		return tls.RequireAndVerifyClientCert
	} else {
		return tls.NoClientCert
	}
}

type clienCertHash struct {
	hash    string
	version string
}

// MaybeGetCredsFromCert extracts user's credentials from certificate
// Those returned credentials could be used for calling IsAllowed function
func MaybeGetCredsFromCert(s *Svc, tlsState *tls.ConnectionState) (*CredsImpl, error) {
	db := fetchDB(s)
	if db == nil {
		return nil, staleError(s)
	}

	// If TLS is nil, then do nothing as it's an http request and not https.
	if tlsState == nil {
		return nil, nil
	}

	cacheSize := db.cacheConfig.ClientCertCacheSize
	if cacheSize == 0 {
		cacheSize = defaultClientCertCacheSize
	}

	s.clientCertCacheOnce.Do(func() {
		s.clientCertCache = utils.NewCache(cacheSize)
	})
	cAuthType := db.tlsConfig.ClientAuthType

	if cAuthType == tls.NoClientCert {
		return nil, nil
	} else if cAuthType == tls.VerifyClientCertIfGiven && len(tlsState.PeerCertificates) == 0 {
		return nil, nil
	} else if len(tlsState.PeerCertificates) == 0 {
		// Only mandatory reaches here with no certificate. The listener is
		// expected to require one in that case, so the handshake rejects
		// such a client and this cannot happen, but that is up to each
		// service and is not guaranteed.
		return nil, ErrClientCertificateRequired
	} else {
		// The leaf certificate is the one which will have the username
		// encoded into it and it's the first entry in 'PeerCertificates'.
		cert := tlsState.PeerCertificates[0]

		h := md5.New()
		h.Write(cert.Raw)
		key := clienCertHash{
			hash:    string(h.Sum(nil)),
			version: db.clientCertAuthVersion,
		}

		val, found := s.clientCertCache.Get(key)
		if found {
			ui, _ := val.(*userIdentity)
			if ui.user == "" {
				return nil, nil
			}
			creds := &CredsImpl{name: ui.user, domain: ui.domain, s: s}
			return creds, nil
		}

		creds, _ := getUserIdentityFromCert(cert, db, s)
		if creds != nil {
			// ns_server names no user when the certificate is not accepted as
			// proof of identity on its own. That is not a failure: returning
			// nil makes the caller fall through to the authorization header,
			// exactly as a request carrying no certificate does. The empty
			// identity is cached like any other, so this costs one round trip
			// per certificate rather than one per request.
			ui := &userIdentity{user: creds.name, domain: creds.domain}
			s.clientCertCache.Add(key, interface{}(ui))
			if creds.name == "" {
				return nil, nil
			}
			return creds, nil
		}

		return nil, ErrUserNotFound
	}
}

func getUserIdentityFromCert(cert *x509.Certificate, db *credsDB, s *Svc) (*CredsImpl, error) {
	if db.authCheckURL == "" {
		return nil, ErrNoAuth
	}

	s.semaphore.wait()
	defer s.semaphore.signal()

	req, err := http.NewRequest("POST", db.extractUserFromCertURL, bytes.NewReader(cert.Raw))
	if err != nil {
		return nil, err
	}
	req.Header.Add("Content-Type", "application/octet-stream")
	if len(db.specialPasswords) > 0 {
		req.SetBasicAuth(db.specialUser, db.specialPasswords[0])
	}

	req.Header.Set("User-Agent", userAgent)

	rv, err := executeReqAndGetCreds(s, req)
	if err != nil {
		return nil, err
	}

	return rv, nil
}

// GetNodeUuid returns UUID of the node cbauth is currently connecting to
func GetNodeUuid(s *Svc) (string, error) {
	db := fetchDB(s)
	if db == nil {
		return "", staleError(s)
	}
	return db.nodeUUID, nil
}

// SetExpectedClusterUuid sets the expected UUID of the cluster we are connecting to
func SetExpectedClusterUuid(s *Svc, clusterUUID string) error {
	s.l.Lock()
	s.clusterUUID = clusterUUID
	s.l.Unlock()
	return nil
}

// GetClusterUuid returns UUID of the cluster cbauth is currently connecting to
func GetClusterUuid(s *Svc) (string, error) {
	db := fetchDB(s)
	if db == nil {
		return "", staleError(s)
	}
	return db.clusterUUID, nil
}

func getCacheStats(cname string, c *utils.Cache) (stats *CacheStats) {
	maxSize, size := 0, 0
	hit, miss := uint64(0), uint64(0)

	if c != nil {
		maxSize, size, hit, miss = c.GetStats()
	}

	stats = &CacheStats{
		Name:    cname,
		MaxSize: maxSize,
		Size:    size,
		Hit:     hit,
		Miss:    miss,
	}

	return
}
