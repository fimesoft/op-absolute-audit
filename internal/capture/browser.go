package capture

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"time"

	"op-absolute-audit/internal/audit"
)

type Request struct {
	URL        string   `json:"url"`
	Method     string   `json:"method"`
	Type       string   `json:"type,omitempty"`
	Status     int      `json:"status,omitempty"`
	DurationMS *float64 `json:"duration_ms,omitempty"`
	Error      string   `json:"error,omitempty"`
}

type Traffic struct {
	Requests  []Request `json:"requests"`
	Truncated bool      `json:"truncated"`
}

type browserMessage struct {
	ID     int
	Method string
	Params struct {
		Timestamp        float64
		RequestID        string
		Type             string
		ErrorText        string
		Request          struct{ URL, Method string }
		Response         struct{ Status int }
		RedirectResponse *struct{ Status int }
	}
	Result struct{ TargetID, SessionID, ErrorText string }
	Error  *struct{ Code int }
}

func Observe(ctx context.Context, chrome string, target *url.URL, duration time.Duration) (Traffic, error) {
	traffic := Traffic{Requests: []Request{}}
	profile, err := os.MkdirTemp("", "op-absolute-audit-")
	if err != nil {
		return traffic, err
	}
	defer os.RemoveAll(profile)
	browserCtx, stop := context.WithCancel(ctx)
	defer stop()

	input, send, err := os.Pipe()
	if err != nil {
		return traffic, err
	}
	defer input.Close()
	defer send.Close()
	receive, output, err := os.Pipe()
	if err != nil {
		return traffic, err
	}
	defer receive.Close()
	defer output.Close()

	cmd := exec.CommandContext(browserCtx, chrome, "--headless", "--remote-debugging-pipe",
		"--user-data-dir="+profile, "--no-first-run", "--disable-background-networking", "about:blank")
	cmd.ExtraFiles = []*os.File{input, output}
	if err := cmd.Start(); err != nil {
		return traffic, err
	}
	input.Close()
	output.Close()
	defer func() {
		stop()
		cmd.Wait()
	}()
	go func() {
		<-browserCtx.Done()
		receive.Close()
		send.Close()
	}()

	reader := bufio.NewReader(receive)
	read := func() (browserMessage, error) {
		var message browserMessage
		data, err := reader.ReadBytes(0)
		if err != nil {
			return message, err
		}
		return message, json.Unmarshal(data[:len(data)-1], &message)
	}

	id := 0
	write := func(method, session string, params map[string]any) error {
		id++
		command := map[string]any{"id": id, "method": method}
		if params != nil {
			command["params"] = params
		}
		if session != "" {
			command["sessionId"] = session
		}
		data, err := json.Marshal(command)
		if err != nil {
			return err
		}
		_, err = send.Write(append(data, 0))
		return err
	}
	call := func(method, session string, params map[string]any) (browserMessage, error) {
		if err := write(method, session, params); err != nil {
			return browserMessage{}, err
		}
		for {
			message, err := read()
			if err != nil {
				return message, fmt.Errorf("%s: %w", method, err)
			}
			if message.ID == id {
				if message.Error != nil {
					return message, fmt.Errorf("%s falló en Chrome (código %d)", method, message.Error.Code)
				}
				return message, nil
			}
		}
	}

	startup := time.AfterFunc(15*time.Second, stop)
	defer startup.Stop()
	created, err := call("Target.createTarget", "", map[string]any{"url": "about:blank"})
	if err != nil {
		return traffic, err
	}
	attached, err := call("Target.attachToTarget", "", map[string]any{"targetId": created.Result.TargetID, "flatten": true})
	if err != nil {
		return traffic, err
	}
	session := attached.Result.SessionID
	if _, err := call("Network.enable", session, nil); err != nil {
		return traffic, err
	}
	startup.Stop()
	deadline := time.Now().Add(duration)
	timer := time.AfterFunc(duration, stop)
	defer timer.Stop()

	if err := write("Page.navigate", session, map[string]any{"url": target.String()}); err != nil {
		return traffic, err
	}
	type startedRequest struct {
		index     int
		timestamp float64
	}
	pending := map[string]startedRequest{}
	for {
		message, err := read()
		if err != nil {
			if ctx.Err() != nil {
				return traffic, ctx.Err()
			}
			if !time.Now().Before(deadline) && browserCtx.Err() != nil {
				return traffic, nil
			}
			return traffic, fmt.Errorf("Chrome interrumpió la captura: %w", err)
		}
		if message.ID == id && (message.Error != nil || message.Result.ErrorText != "") {
			return traffic, errors.New("Chrome no pudo navegar a la URL")
		}
		event := message.Params
		started, exists := pending[event.RequestID]
		index := started.index
		switch message.Method {
		case "Network.requestWillBeSent":
			if exists && event.RedirectResponse != nil {
				traffic.Requests[index].Status = event.RedirectResponse.Status
				durationMS := (event.Timestamp - started.timestamp) * 1000
				traffic.Requests[index].DurationMS = &durationMS
				delete(pending, event.RequestID)
			}
			target, err := ParseTarget(event.Request.URL)
			if err != nil {
				continue
			}
			if len(traffic.Requests) >= 10000 {
				traffic.Truncated = true
				continue
			}
			pending[event.RequestID] = startedRequest{len(traffic.Requests), event.Timestamp}
			traffic.Requests = append(traffic.Requests, Request{
				URL: audit.DisplayURL(target), Method: event.Request.Method, Type: event.Type,
			})
		case "Network.responseReceived":
			if exists {
				traffic.Requests[index].Status = event.Response.Status
				traffic.Requests[index].Type = event.Type
			}
		case "Network.loadingFailed":
			if exists {
				traffic.Requests[index].Error = event.ErrorText
				durationMS := (event.Timestamp - started.timestamp) * 1000
				traffic.Requests[index].DurationMS = &durationMS
				delete(pending, event.RequestID)
			}
		case "Network.loadingFinished":
			if exists {
				durationMS := (event.Timestamp - started.timestamp) * 1000
				traffic.Requests[index].DurationMS = &durationMS
				delete(pending, event.RequestID)
			}
		}
	}
}
