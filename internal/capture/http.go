package capture

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"op-absolute-audit/internal/audit"
)

func ParseTarget(raw string) (*url.URL, error) {
	target, err := url.Parse(raw)
	if err != nil || target.Hostname() == "" || target.User != nil || (target.Scheme != "http" && target.Scheme != "https") {
		return nil, errors.New("se requiere una URL HTTP o HTTPS absoluta sin credenciales")
	}
	return target, nil
}

func HTTP(timeout time.Duration) audit.Fetch {
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return func(ctx context.Context, target *url.URL) (audit.Snapshot, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return audit.Snapshot{}, errors.New("no se pudo preparar la petición HTTP")
		}
		request.Header.Set("User-Agent", "op-absolute-audit/0.1")
		response, err := client.Do(request)
		if err != nil {
			if ctx.Err() != nil {
				return audit.Snapshot{}, ctx.Err()
			}
			var transportError *url.Error
			if errors.As(err, &transportError) && transportError.Timeout() {
				return audit.Snapshot{}, errors.New("tiempo de espera HTTP agotado")
			}
			return audit.Snapshot{}, errors.New("falló la conexión HTTP")
		}
		defer response.Body.Close()
		return audit.Snapshot{URL: target.String(), Status: response.StatusCode, Headers: response.Header}, nil
	}
}
