package server

import (
	"bytes"
	"embed"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"path/filepath"
	"strings"
	"time"
)

//go:embed all:dist
var embeddedDist embed.FS

// DistFS returns the embedded WebUI dist sub-filesystem rooted at dist/.
func DistFS() (fs.FS, error) {
	return fs.Sub(embeddedDist, "dist")
}

// buildSPAHandler serves static files from fsys and falls back to index.html
// for client-side SPA routes on GET/HEAD requests.
func buildSPAHandler(fsys fs.FS) http.Handler {
	if fsys == nil {
		var err error
		fsys, err = DistFS()
		if err != nil {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "embedded UI unavailable", http.StatusInternalServerError)
			})
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, methodNotAllowedError(r.Method))
			return
		}

		cleanPath := path.Clean("/" + strings.TrimPrefix(r.URL.Path, "/"))
		relPath := strings.TrimPrefix(cleanPath, "/")
		if relPath == "" {
			relPath = "index.html"
		}

		// Try exact static asset first.
		if serveEmbeddedFile(w, r, fsys, relPath) {
			return
		}

		// If the path looks like a missing static asset with an explicit file extension
		// (e.g. .js, .css, .map, .png, .svg, .ico, .woff2, .wasm), return 404 instead of HTML
		// unless the extension is .html.
		ext := strings.ToLower(filepath.Ext(relPath))
		if ext != "" && ext != ".html" {
			http.NotFound(w, r)
			return
		}

		// SPA fallback to index.html for client-side navigation routes.
		if serveEmbeddedFile(w, r, fsys, "index.html") {
			return
		}

		http.NotFound(w, r)
	})
}

func serveEmbeddedFile(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) bool {
	if strings.Contains(name, "..") {
		return false
	}
	f, err := fsys.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil || stat.IsDir() {
		return false
	}

	data, err := io.ReadAll(f)
	if err != nil {
		return false
	}

	ctype := detectContentType(name, data)
	w.Header().Set("Content-Type", ctype)
	if name == "index.html" || strings.HasSuffix(name, ".html") {
		w.Header().Set("Cache-Control", "no-cache")
	} else if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}

	modTime := stat.ModTime()
	if modTime.IsZero() {
		modTime = time.Unix(0, 0)
	}
	http.ServeContent(w, r, filepath.Base(name), modTime, bytes.NewReader(data))
	return true
}

func detectContentType(name string, data []byte) string {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json", ".map":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".ico":
		return "image/x-icon"
	case ".wasm":
		return "application/wasm"
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	}
	if byExt := mime.TypeByExtension(ext); byExt != "" {
		return byExt
	}
	return http.DetectContentType(data)
}
