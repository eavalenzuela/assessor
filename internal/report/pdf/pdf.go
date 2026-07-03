package pdf

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/t3rmit3/assessor/internal/finding"
	"github.com/t3rmit3/assessor/internal/report/html"
)

// Write renders the report to PDF. It tries Chrome/Chromium headless first
// (best-looking output) and falls back to a wkhtmltopdf invocation. If neither
// tool is available the function returns an error so the caller can choose to
// emit JSON/HTML instead — we avoid bundling gofpdf at this stage to keep the
// dep tree clean while the renderer choice is still in flux.
func Write(out string, r finding.Report) error {
	doc, err := html.Render(r)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "assessor-*.html")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(doc); err != nil {
		return err
	}
	tmp.Close()

	if bin := findChrome(); bin != "" {
		return runChrome(bin, tmp.Name(), out)
	}
	if bin, err := exec.LookPath("wkhtmltopdf"); err == nil {
		cmd := exec.Command(bin, "--quiet", tmp.Name(), out)
		return cmd.Run()
	}
	return fmt.Errorf("no PDF renderer found: install chromium, google-chrome, or wkhtmltopdf (or use --html/--json)")
}

func findChrome() string {
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser", "chrome"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

func runChrome(bin, htmlPath, outPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin,
		"--headless=new",
		"--disable-gpu",
		"--no-sandbox",
		"--no-pdf-header-footer",
		"--print-to-pdf="+outPath,
		"file://"+htmlPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("chrome: %w: %s", err, string(out))
	}
	return nil
}
