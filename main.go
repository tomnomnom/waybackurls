package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// no overall timeout: responses can be huge and are streamed,
// so only limit how long we wait for the server to respond
var client = &http.Client{
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	},
}

const maxAttempts = 3

func main() {

	var domains []string

	var dates bool
	flag.BoolVar(&dates, "dates", false, "show date of fetch in the first column")

	var noSubs bool
	flag.BoolVar(&noSubs, "no-subs", false, "don't include subdomains of the target domain")

	var getVersionsFlag bool
	flag.BoolVar(&getVersionsFlag, "get-versions", false, "list URLs for crawled versions of input URL(s)")

	flag.Parse()

	if flag.NArg() > 0 {
		// fetch for a single domain
		domains = []string{flag.Arg(0)}
	} else {

		// fetch for all domains from stdin
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			domains = append(domains, line)
		}

		if err := sc.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "failed to read input: %s\n", err)
		}
	}

	if len(domains) == 0 {
		fmt.Fprintln(os.Stderr, "no input: pass a domain as an argument or on stdin")
		fmt.Fprintln(os.Stderr, "note: flags must come before the domain, e.g. waybackurls -no-subs example.com")
		os.Exit(1)
	}

	// get-versions mode
	if getVersionsFlag {

		for _, u := range domains {
			versions, err := getVersions(u)
			if err != nil {
				fmt.Fprintf(os.Stderr, "get-versions error for %s: %v\n", u, err)
				continue
			}
			if len(versions) > 0 {
				fmt.Println(strings.Join(versions, "\n"))
			}
		}

		return
	}

	sources := []struct {
		name string
		fn   fetchFn
	}{
		{"wayback", getWaybackURLs},
		{"commoncrawl", getCommonCrawlURLs},
		{"virustotal", getVirusTotalURLs},
	}

	for _, domain := range domains {

		domain = cleanDomain(domain)
		if domain == "" {
			continue
		}

		var wg sync.WaitGroup
		wurls := make(chan wurl, 1024)

		for _, s := range sources {
			wg.Add(1)
			s := s
			go func() {
				defer wg.Done()

				count := 0
				emit := func(r wurl) {
					if noSubs && isSubdomain(r.url, domain) {
						return
					}
					count++
					wurls <- r
				}

				if err := s.fn(domain, noSubs, emit); err != nil {
					fmt.Fprintf(os.Stderr, "[%s] error for %s after %d URLs: %v\n", s.name, domain, count, err)
					return
				}
				fmt.Fprintf(os.Stderr, "[%s] done: %d URLs for %s\n", s.name, count, domain)
			}()
		}

		go func() {
			wg.Wait()
			close(wurls)
		}()

		// print as results arrive (unbuffered) so nothing is lost
		// if the connection drops or the user hits Ctrl+C
		seen := make(map[string]bool)
		for w := range wurls {
			if seen[w.url] {
				continue
			}
			seen[w.url] = true

			if dates {

				d, err := time.Parse("20060102150405", w.date)
				if err != nil {
					// not every source has a date
					if w.date != "" {
						fmt.Fprintf(os.Stderr, "failed to parse date [%s] for URL [%s]\n", w.date, w.url)
					}
					fmt.Println(w.url)
					continue
				}

				fmt.Printf("%s %s\n", d.Format(time.RFC3339), w.url)

			} else {
				fmt.Println(w.url)
			}
		}
	}

}

type wurl struct {
	date string
	url  string
}

// emitFn is called for each URL as it is found
type emitFn func(wurl)

type fetchFn func(domain string, noSubs bool, emit emitFn) error

// get retries on network errors, 5xx and 429; other 4xx
// errors won't improve by retrying so are returned straight away
func get(rawURL string) (*http.Response, error) {
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req, err := http.NewRequest("GET", rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "waybackurls")

		resp, err := client.Do(req)
		if err == nil {
			if resp.StatusCode == http.StatusOK {
				return resp, nil
			}
			lastErr = fmt.Errorf("unexpected status %s", resp.Status)
			resp.Body.Close()

			if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return nil, lastErr
			}
		} else {
			lastErr = err
		}

		if attempt < maxAttempts {
			wait := time.Duration(attempt) * 3 * time.Second
			fmt.Fprintf(os.Stderr, "attempt %d/%d failed (%v), retrying in %s\n", attempt, maxAttempts, lastErr, wait)
			time.Sleep(wait)
		}
	}

	return nil, fmt.Errorf("gave up after %d attempts: %v", maxAttempts, lastErr)
}

// strip scheme, path and whitespace from input
func cleanDomain(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	return s
}

func getWaybackURLs(domain string, noSubs bool, emit emitFn) error {
	subsWildcard := "*."
	if noSubs {
		subsWildcard = ""
	}

	// fl limits the response to the fields we use,
	// which is much lighter on the CDX server
	res, err := get(
		fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=%s%s/*&output=json&collapse=urlkey&fl=timestamp,original", subsWildcard, domain),
	)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	// stream the rows rather than reading the whole response
	// into memory; large domains can be hundreds of MB
	dec := json.NewDecoder(res.Body)

	tok, err := dec.Token()
	if err == io.EOF {
		// empty body means no captures
		return nil
	}
	if err != nil {
		return fmt.Errorf("bad JSON response: %v", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return fmt.Errorf("unexpected response format")
	}

	first := true
	for dec.More() {
		var row []string
		if err := dec.Decode(&row); err != nil {
			return fmt.Errorf("stream interrupted: %v", err)
		}

		// the first row is the header, so skip it
		if first {
			first = false
			continue
		}
		if len(row) < 2 {
			continue
		}
		emit(wurl{date: row[0], url: row[1]})
	}

	return nil
}

// use the newest index rather than a hardcoded one that goes stale
func latestCommonCrawlIndex() (string, error) {
	res, err := get("https://index.commoncrawl.org/collinfo.json")
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	var indexes []struct {
		API string `json:"cdx-api"`
	}
	if err := json.NewDecoder(res.Body).Decode(&indexes); err != nil {
		return "", fmt.Errorf("bad collinfo JSON: %v", err)
	}
	if len(indexes) == 0 || indexes[0].API == "" {
		return "", fmt.Errorf("no Common Crawl indexes found")
	}

	return indexes[0].API, nil
}

func getCommonCrawlURLs(domain string, noSubs bool, emit emitFn) error {
	subsWildcard := "*."
	if noSubs {
		subsWildcard = ""
	}

	api, err := latestCommonCrawlIndex()
	if err != nil {
		return err
	}

	res, err := get(
		fmt.Sprintf("%s?url=%s%s/*&output=json", api, subsWildcard, domain),
	)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	sc := bufio.NewScanner(res.Body)

	// some lines are longer than the default 64KB limit
	sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)

	for sc.Scan() {

		wrapper := struct {
			URL       string `json:"url"`
			Timestamp string `json:"timestamp"`
		}{}

		if err := json.Unmarshal([]byte(sc.Text()), &wrapper); err != nil {
			continue
		}
		if wrapper.URL == "" {
			continue
		}

		emit(wurl{date: wrapper.Timestamp, url: wrapper.URL})
	}

	return sc.Err()
}

func getVirusTotalURLs(domain string, noSubs bool, emit emitFn) error {
	apiKey := os.Getenv("VT_API_KEY")
	if apiKey == "" {
		// no API key isn't an error,
		// just don't fetch
		return nil
	}

	fetchURL := fmt.Sprintf(
		"https://www.virustotal.com/vtapi/v2/domain/report?apikey=%s&domain=%s",
		url.QueryEscape(apiKey),
		url.QueryEscape(domain),
	)

	resp, err := get(fetchURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	wrapper := struct {
		URLs []struct {
			URL string `json:"url"`
			// TODO: handle VT date format (2018-03-26 09:22:43)
			//Date string `json:"scan_date"`
		} `json:"detected_urls"`
	}{}

	if err := json.NewDecoder(resp.Body).Decode(&wrapper); err != nil {
		return fmt.Errorf("bad JSON response: %v", err)
	}

	for _, u := range wrapper.URLs {
		emit(wurl{url: u.URL})
	}

	return nil
}

func isSubdomain(rawUrl, domain string) bool {
	u, err := url.Parse(rawUrl)
	if err != nil {
		// we can't parse the URL so just
		// err on the side of including it in output
		return false
	}

	return strings.ToLower(u.Hostname()) != strings.ToLower(domain)
}

func getVersions(u string) ([]string, error) {
	out := make([]string, 0)

	resp, err := get(fmt.Sprintf(
		"https://web.archive.org/cdx/search/cdx?url=%s&output=json", url.QueryEscape(u),
	))
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()

	r := [][]string{}

	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return out, err
	}

	first := true
	seen := make(map[string]bool)
	for _, s := range r {

		// skip the first element, it's the field names
		if first {
			first = false
			continue
		}

		// fields: "urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length"
		if len(s) < 6 {
			continue
		}
		if seen[s[5]] {
			continue
		}
		seen[s[5]] = true
		out = append(out, fmt.Sprintf("https://web.archive.org/web/%sif_/%s", s[1], s[2]))
	}

	return out, nil
}
