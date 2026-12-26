// Package alert sends webhook notifications for router offline/online and
// new-device events. Config lives in app_settings:
// alert_webhook_enabled ("true"/"false") and alert_webhook_url.
package alert

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"mikromon/internal/store"
)

const cooldown = 5 * time.Minute

type Notifier struct {
	store  *store.Store
	client *http.Client
	mu     sync.Mutex
	last   map[string]time.Time
}

func New(st *store.Store) *Notifier {
	return &Notifier{
		store:  st,
		client: &http.Client{Timeout: 10 * time.Second},
		last:   make(map[string]time.Time),
	}
}

func (n *Notifier) Config() (enabled bool, url string) {
	return n.store.GetSetting("alert_webhook_enabled") == "true",
		strings.TrimSpace(n.store.GetSetting("alert_webhook_url"))
}

func (n *Notifier) SaveConfig(enabled bool, url string) error {
	v := "false"
	if enabled {
		v = "true"
	}
	if err := n.store.SetSetting("alert_webhook_enabled", v); err != nil {
		return err
	}
	return n.store.SetSetting("alert_webhook_url", strings.TrimSpace(url))
}

// Notify queues an alert if enabled; same event type is rate-limited to one
// per cooldown window. Sending is asynchronous and never blocks the caller.
func (n *Notifier) Notify(event, title, message string) {
	enabled, url := n.Config()
	if !enabled || url == "" {
		return
	}
	n.mu.Lock()
	if t, ok := n.last[event]; ok && time.Since(t) < cooldown {
		n.mu.Unlock()
		return
	}
	n.last[event] = time.Now()
	n.mu.Unlock()
	go func() {
		if err := n.send(url, event, title, message); err != nil {
			log.Printf("alert webhook %s err: %v", event, err)
		}
	}()
}

// SendTest delivers a test alert synchronously so the UI can report errors.
func (n *Notifier) SendTest(url string) error {
	url = strings.TrimSpace(url)
	if url == "" {
		_, url = n.Config()
	}
	if url == "" {
		return fmt.Errorf("webhook URL is empty")
	}
	return n.send(url, "test", "MikroMon test alert", "Webhook is working.")
}

func (n *Notifier) send(url, event, title, message string) error {
	body, _ := json.Marshal(map[string]any{
		"event":   event,
		"title":   title,
		"message": message,
		"time":    time.Now().Format(time.RFC3339),
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MikroMon")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
