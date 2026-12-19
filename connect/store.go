package connect

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// MaxDevices 是每个账号的设备上限：防的是失控的客户端循环注册，不是套餐限制。
const MaxDevices = 100

// Account 是一个 Google 账号，按 subject 做键（subject 不变；email 会变）。
type Account struct {
	Sub     string `json:"sub"`
	Email   string `json:"email"`
	Created int64  `json:"created"`
	Banned  bool   `json:"banned,omitempty"`
}

// Device 是一台注册过的设备：公钥是唯一的凭据，私钥在设备上。
type Device struct {
	ID       string `json:"id"`
	Account  string `json:"account"` // Account.Sub
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Pub      []byte `json:"pub"`
	Created  int64  `json:"created"`
	LastSeen int64  `json:"lastSeen,omitempty"`
}

type storeFile struct {
	V        int                 `json:"v"`
	Accounts map[string]*Account `json:"accounts"`
	Devices  map[string]*Device  `json:"devices"`
}

// Store 把账号和设备存在一个 JSON 文件里（<dir>/connect.json）。用户量小；以后要换数据库，
// 方法不变、换掉里面就行。
type Store struct {
	Dir string

	mu    sync.Mutex
	f     *storeFile
	mtime time.Time
}

func (s *Store) path() string { return filepath.Join(s.Dir, "connect.json") }

func (s *Store) load() error {
	if s.f != nil {
		// CLI（如 dialhome connect ban）可能在另一个进程里改了文件：mtime 变了就重读。
		if st, err := os.Stat(s.path()); err == nil && !st.ModTime().Equal(s.mtime) {
			s.f = nil
		} else {
			return nil
		}
	}
	f := &storeFile{V: 1, Accounts: map[string]*Account{}, Devices: map[string]*Device{}}
	st, statErr := os.Stat(s.path())
	b, err := os.ReadFile(s.path())
	if err == nil {
		if err := json.Unmarshal(b, f); err != nil {
			return err
		}
		if f.Accounts == nil {
			f.Accounts = map[string]*Account{}
		}
		if f.Devices == nil {
			f.Devices = map[string]*Device{}
		}
		if statErr == nil {
			s.mtime = st.ModTime()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.f = f
	return nil
}

func (s *Store) save() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.f, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path()); err != nil {
		return err
	}
	if st, err := os.Stat(s.path()); err == nil {
		s.mtime = st.ModTime()
	}
	return nil
}

// UpsertAccount 记下登录过的 Google 账号（每次都刷新 email）。
func (s *Store) UpsertAccount(sub, email string) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, err
	}
	a := s.f.Accounts[sub]
	if a == nil {
		a = &Account{Sub: sub, Created: time.Now().Unix()}
		s.f.Accounts[sub] = a
	}
	a.Email = email
	return a, s.save()
}

func (s *Store) Account(sub string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.load() != nil {
		return Account{}, false
	}
	a, ok := s.f.Accounts[sub]
	if !ok {
		return Account{}, false
	}
	return *a, true
}

// Accounts 返回所有登录过的账号。
func (s *Store) Accounts() []Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.load() != nil {
		return nil
	}
	out := make([]Account, 0, len(s.f.Accounts))
	for _, a := range s.f.Accounts {
		out = append(out, *a)
	}
	return out
}

// SetBanned 按邮箱（不区分大小写）或 sub 封禁 / 解封一个账号。
func (s *Store) SetBanned(emailOrSub string, banned bool) (Account, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return Account{}, false, err
	}
	q := strings.ToLower(strings.TrimSpace(emailOrSub))
	for _, a := range s.f.Accounts {
		if a.Sub == emailOrSub || strings.ToLower(a.Email) == q {
			a.Banned = banned
			return *a, true, s.save()
		}
	}
	return Account{}, false, nil
}

// Register 给账号加一台设备；给的 id 属于同一账号时就更新那台
// （再登录一次沿用 id，其他设备和它的配对才不会失效）。
func (s *Store) Register(account, id string, pub ed25519.PublicKey, name, kind string) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return Device{}, err
	}
	if len(pub) != ed25519.PublicKeySize {
		return Device{}, errors.New("bad public key")
	}
	if d := s.f.Devices[id]; id != "" && d != nil && d.Account == account {
		d.Pub, d.Name, d.Kind = pub, name, kind
		return *d, s.save()
	}
	n := 0
	for _, d := range s.f.Devices {
		if d.Account == account {
			n++
		}
	}
	if n >= MaxDevices {
		return Device{}, errors.New("too many devices on this account")
	}
	d := &Device{ID: newID(), Account: account, Name: name, Kind: kind, Pub: pub, Created: time.Now().Unix()}
	s.f.Devices[d.ID] = d
	return *d, s.save()
}

func (s *Store) Device(id string) (Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.load() != nil {
		return Device{}, false
	}
	d, ok := s.f.Devices[id]
	if !ok {
		return Device{}, false
	}
	return *d, true
}

// Devices 返回一个账号的设备。
func (s *Store) Devices(account string) []Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.load() != nil {
		return nil
	}
	var out []Device
	for _, d := range s.f.Devices {
		if d.Account == account {
			out = append(out, *d)
		}
	}
	return out
}

// Remove 删掉账号里的一台设备。账号里没有这台设备时返回 false。
func (s *Store) Remove(account, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return false, err
	}
	d := s.f.Devices[id]
	if d == nil || d.Account != account {
		return false, nil
	}
	delete(s.f.Devices, id)
	return true, s.save()
}

func (s *Store) Rename(id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	if d := s.f.Devices[id]; d != nil {
		d.Name = name
		return s.save()
	}
	return nil
}

// Seen 记下设备最后一次在线的时间（连上和断开时各调一次，直接写盘）。
func (s *Store) Seen(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.load() != nil {
		return
	}
	if d := s.f.Devices[id]; d != nil {
		d.LastSeen = time.Now().Unix()
		_ = s.save()
	}
}

func newID() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func cleanName(n string) string {
	n = strings.TrimSpace(n)
	if r := []rune(n); len(r) > 64 {
		n = string(r[:64])
	}
	if n == "" {
		n = "device"
	}
	return n
}
