package audit

import (
	"context"
	"net/url"
	"sync"
)

type Endpoint struct {
	URL      string    `json:"url"`
	Status   int       `json:"status,omitempty"`
	Findings []Finding `json:"findings"`
	Error    string    `json:"error,omitempty"`
}

type Fetch func(context.Context, *url.URL) (Snapshot, error)

func Run(ctx context.Context, targets []*url.URL, concurrency int, fetch Fetch, rules ...Rule) []Endpoint {
	results := make([]Endpoint, len(targets))
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(concurrency, len(targets)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for index := range jobs {
				target := targets[index]
				result := Endpoint{URL: DisplayURL(target), Findings: []Finding{}}
				snapshot, err := fetch(ctx, target)
				if err != nil {
					result.Error = err.Error()
				} else {
					result.Status = snapshot.Status
					for _, rule := range rules {
						result.Findings = append(result.Findings, rule.Evaluate(snapshot)...)
					}
				}
				results[index] = result
			}
		}()
	}
	for index, target := range targets {
		select {
		case <-ctx.Done():
			results[index] = Endpoint{URL: DisplayURL(target), Findings: []Finding{}, Error: ctx.Err().Error()}
		case jobs <- index:
		}
	}
	close(jobs)
	workers.Wait()
	return results
}

// DisplayURL drops credentials, query parameters and fragments from reports.
func DisplayURL(target *url.URL) string {
	return target.Scheme + "://" + target.Host + target.EscapedPath()
}
