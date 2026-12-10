package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func gunzipBytes(t *testing.T, compressed []byte) []byte {
	t.Helper()
	r, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	defer r.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("gzip read failed: %v", err)
	}
	return out
}

func assertSingleVaryAcceptEncoding(t *testing.T, label string, h http.Header) {
	t.Helper()
	count := 0
	for _, v := range h.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "Accept-Encoding") {
				count++
			}
		}
	}
	if count != 1 {
		t.Fatalf("%s expected exactly one Vary: Accept-Encoding token, got headers=%v", label, h.Values("Vary"))
	}
}

func TestPublicAssetsMinifiedAndRawSourcesExcludedFromEmbed(t *testing.T) {
	if err := verifyEmbeddedWebAssets(); err != nil {
		t.Fatalf("verifyEmbeddedWebAssets failed: %v", err)
	}

	checks := []struct {
		name           string
		minReductionPc float64
	}{
		{name: "monitor.js", minReductionPc: 45},
		{name: "theme.js", minReductionPc: 35},
		// Clean 2-space formatted CSS without verbose review-log comments minifies ~21%.
		{name: "styles.css", minReductionPc: 18},
	}

	for _, tc := range checks {
		rawPath := filepath.Join("web", "public", "assets", tc.name)
		rawBytes, err := os.ReadFile(rawPath)
		if err != nil {
			t.Fatalf("read raw source %s failed: %v", rawPath, err)
		}
		if _, err := webFS.Open(path.Join("web/public/assets", tc.name)); err == nil {
			t.Fatalf("raw unminified web/public/assets/%s must not be embedded in webFS", tc.name)
		}
		minBytes, err := webFS.ReadFile(path.Join("web/dist/public/assets", tc.name))
		if err != nil {
			t.Fatalf("read embedded minified web/dist/public/assets/%s failed: %v", tc.name, err)
		}
		if len(minBytes) == 0 || len(minBytes) >= len(rawBytes) {
			t.Fatalf("minified %s expected smaller than raw (%d), got %d", tc.name, len(rawBytes), len(minBytes))
		}
		reduction := (1.0 - float64(len(minBytes))/float64(len(rawBytes))) * 100.0
		if reduction < tc.minReductionPc {
			t.Fatalf("minified %s reduction %.1f%% < expected %.1f%% (raw=%d min=%d)", tc.name, reduction, tc.minReductionPc, len(rawBytes), len(minBytes))
		}
	}
}

func TestFontAndLicenseDeduplicationInEmbeddedFS(t *testing.T) {
	fontFiles := map[string][]string{}
	licenseFiles := map[string][]string{}
	var adminCSS []byte

	err := fs.WalkDir(webFS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		base := path.Base(p)
		switch strings.ToLower(path.Ext(base)) {
		case ".woff2", ".woff":
			fontFiles[base] = append(fontFiles[base], p)
		}
		if strings.HasSuffix(base, "-OFL.txt") {
			licenseFiles[base] = append(licenseFiles[base], p)
		}
		if strings.HasPrefix(p, "web/dist/admin/assets/index-") && strings.HasSuffix(p, ".css") {
			data, rerr := webFS.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			adminCSS = data
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk webFS failed: %v", err)
	}

	if len(fontFiles) != 2 {
		t.Fatalf("expected exactly 2 distinct embedded font files, got %v", fontFiles)
	}
	for _, name := range []string{"inter-latin.woff2", "geist-mono-latin.woff2"} {
		paths := fontFiles[name]
		if len(paths) != 1 || paths[0] != "web/public/assets/"+name {
			t.Fatalf("expected single canonical embedded copy of %s at web/public/assets/%s, got %v", name, name, paths)
		}
	}

	if len(licenseFiles) != 2 {
		t.Fatalf("expected exactly 2 distinct embedded license files, got %v", licenseFiles)
	}
	for _, name := range []string{"inter-OFL.txt", "geist-OFL.txt"} {
		paths := licenseFiles[name]
		if len(paths) != 1 || paths[0] != "web/public/assets/"+name {
			t.Fatalf("expected single canonical embedded copy of %s at web/public/assets/%s, got %v", name, name, paths)
		}
	}

	if len(adminCSS) == 0 {
		t.Fatalf("expected built admin CSS bundle in web/dist/admin/assets/index-*.css")
	}
	cssText := string(adminCSS)
	for _, font := range []string{"inter-latin.woff2", "geist-mono-latin.woff2"} {
		if !strings.Contains(cssText, "./"+font) {
			t.Fatalf("admin CSS must reference relative ./%s for reverse-proxy and custom AdminPath compatibility", font)
		}
		if strings.Contains(cssText, "/assets/"+font) {
			t.Fatalf("admin CSS must not contain root-relative /assets/%s", font)
		}
	}
}

func TestWebAssetDeliverySinglePortAndSplitPortModes(t *testing.T) {
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}

	var hashedAdminJS, hashedAdminCSS string
	adminEntries, err := fs.ReadDir(webRoot, "dist/admin/assets")
	if err != nil {
		t.Fatalf("ReadDir dist/admin/assets failed: %v", err)
	}
	for _, e := range adminEntries {
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(e.Name(), "index-") && strings.HasSuffix(e.Name(), ".js") {
			hashedAdminJS = e.Name()
		}
		if strings.HasPrefix(e.Name(), "index-") && strings.HasSuffix(e.Name(), ".css") {
			hashedAdminCSS = e.Name()
		}
	}
	if hashedAdminJS == "" || hashedAdminCSS == "" {
		t.Fatalf("expected hashed admin index JS and CSS, got js=%q css=%q", hashedAdminJS, hashedAdminCSS)
	}

	modes := []struct {
		name      string
		splitMode bool
		adminPath string
		prefix    string
	}{
		{name: "single-port-default", splitMode: false, adminPath: "/admin"},
		{name: "split-port-default", splitMode: true, adminPath: "/admin"},
		{name: "split-port-nested-admin-and-prefix", splitMode: true, adminPath: "/ops/panel", prefix: "/cm"},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			store := newTestStore(t)
			store.settings.AdminPath = mode.adminPath
			hub := &Hub{}
			pubMux, admMux, err := newRouteMuxes(routeDeps{
				cfg:                 Config{JWTSecret: "asset-delivery-secret"},
				store:               store,
				hub:                 hub,
				splitMode:           mode.splitMode,
				trustedProxyHeaders: mode.prefix != "",
				webRoot:             webRoot,
			})
			if err != nil {
				t.Fatalf("newRouteMuxes failed: %v", err)
			}

			wrap := func(h http.Handler) http.Handler {
				if mode.prefix != "" {
					h = stripForwardedPrefixPath(h, true)
				}
				return withGzip(h)
			}
			pubHandler := wrap(pubMux)
			admHandler := wrap(admMux)

			newReq := func(method, p string) *http.Request {
				req := httptest.NewRequest(method, mode.prefix+p, nil)
				if mode.prefix != "" {
					req.Header.Set("X-Forwarded-Prefix", mode.prefix)
				}
				return req
			}

			// 1. Public & Admin HTML pages return 200.
			for _, tc := range []struct {
				h    http.Handler
				path string
			}{
				{pubHandler, "/"},
				{admHandler, mode.adminPath + "/"},
			} {
				rec := httptest.NewRecorder()
				tc.h.ServeHTTP(rec, newReq(http.MethodGet, tc.path))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
					t.Fatalf("GET %s expected 200 text/html, got %d ct=%q", tc.path, rec.Code, rec.Header().Get("Content-Type"))
				}
			}

			// 2. Public minified JS/CSS + SVG: precompressed gzip, exact Content-Length, single Vary, deterministic ETag -> 304, Range, HEAD, 405.
			publicChecks := []struct {
				urlPath   string
				embedPath string
				wantCT    string
			}{
				{"/assets/monitor.js", "dist/public/assets/monitor.js", "text/javascript; charset=utf-8"},
				{"/assets/theme.js", "dist/public/assets/theme.js", "text/javascript; charset=utf-8"},
				{"/assets/styles.css", "dist/public/assets/styles.css", "text/css; charset=utf-8"},
				{"/assets/site-background.svg", "public/assets/site-background.svg", "image/svg+xml"},
			}
			for _, pc := range publicChecks {
				wantRaw, err := fs.ReadFile(webRoot, pc.embedPath)
				if err != nil {
					t.Fatalf("read %s failed: %v", pc.embedPath, err)
				}

				// Gzipped GET
				recGz := httptest.NewRecorder()
				reqGz := newReq(http.MethodGet, pc.urlPath)
				reqGz.Header.Set("Accept-Encoding", "gzip")
				pubHandler.ServeHTTP(recGz, reqGz)
				if recGz.Code != http.StatusOK {
					t.Fatalf("GET %s (gzip) expected 200, got %d", pc.urlPath, recGz.Code)
				}
				if gotCT := recGz.Header().Get("Content-Type"); gotCT != pc.wantCT {
					t.Fatalf("GET %s Content-Type=%q, want %q", pc.urlPath, gotCT, pc.wantCT)
				}
				if gotCC := recGz.Header().Get("Cache-Control"); gotCC != "public, max-age=0, must-revalidate" {
					t.Fatalf("GET %s Cache-Control=%q, want public revalidated", pc.urlPath, gotCC)
				}
				if gotEnc := recGz.Header().Get("Content-Encoding"); gotEnc != "gzip" {
					t.Fatalf("GET %s expected Content-Encoding=gzip, got %q", pc.urlPath, gotEnc)
				}
				if gotCL := recGz.Header().Get("Content-Length"); gotCL != strconv.Itoa(recGz.Body.Len()) {
					t.Fatalf("GET %s expected precompressed Content-Length=%d, got %q", pc.urlPath, recGz.Body.Len(), gotCL)
				}
				assertSingleVaryAcceptEncoding(t, pc.urlPath+" (gzip)", recGz.Header())
				if recGz.Body.Len() >= len(wantRaw) {
					t.Fatalf("GET %s gzipped body (%d) should be smaller than raw (%d)", pc.urlPath, recGz.Body.Len(), len(wantRaw))
				}
				decoded := gunzipBytes(t, recGz.Body.Bytes())
				if !bytes.Equal(decoded, wantRaw) {
					t.Fatalf("GET %s gunzipped payload mismatch (got %d bytes, want %d bytes)", pc.urlPath, len(decoded), len(wantRaw))
				}
				etag := recGz.Header().Get("ETag")
				if !strings.HasPrefix(etag, `W/"`) {
					t.Fatalf("GET %s expected weak ETag, got %q", pc.urlPath, etag)
				}

				// Identity GET (no Accept-Encoding)
				recRaw := httptest.NewRecorder()
				pubHandler.ServeHTTP(recRaw, newReq(http.MethodGet, pc.urlPath))
				if recRaw.Code != http.StatusOK || recRaw.Header().Get("Content-Encoding") != "" {
					t.Fatalf("GET %s (raw) expected 200 uncompressed, got %d enc=%q", pc.urlPath, recRaw.Code, recRaw.Header().Get("Content-Encoding"))
				}
				assertSingleVaryAcceptEncoding(t, pc.urlPath+" (raw)", recRaw.Header())
				if recRaw.Header().Get("ETag") != etag {
					t.Fatalf("GET %s ETag mismatch between gzip (%q) and raw (%q)", pc.urlPath, etag, recRaw.Header().Get("ETag"))
				}
				if !bytes.Equal(recRaw.Body.Bytes(), wantRaw) {
					t.Fatalf("GET %s raw body mismatch", pc.urlPath)
				}

				// Conditional GET -> 304 Not Modified (weak & quoted list comparison)
				for _, inm := range []string{etag, strings.TrimPrefix(etag, "W/"), `"other", ` + etag} {
					rec304 := httptest.NewRecorder()
					req304 := newReq(http.MethodGet, pc.urlPath)
					req304.Header.Set("Accept-Encoding", "gzip")
					req304.Header.Set("If-None-Match", inm)
					pubHandler.ServeHTTP(rec304, req304)
					if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
						t.Fatalf("GET %s If-None-Match=%s expected 304 empty body, got %d len=%d", pc.urlPath, inm, rec304.Code, rec304.Body.Len())
					}
					if rec304.Header().Get("Content-Encoding") != "" {
						t.Fatalf("304 %s must not emit Content-Encoding", pc.urlPath)
					}
					if rec304.Header().Get("ETag") != etag || rec304.Header().Get("Cache-Control") != "public, max-age=0, must-revalidate" {
						t.Fatalf("304 %s missing ETag/Cache-Control: etag=%q cc=%q", pc.urlPath, rec304.Header().Get("ETag"), rec304.Header().Get("Cache-Control"))
					}
					assertSingleVaryAcceptEncoding(t, pc.urlPath+" (304)", rec304.Header())
				}

				// HEAD with Accept-Encoding: gzip -> 200, empty body, precompressed Content-Length
				recHead := httptest.NewRecorder()
				reqHead := newReq(http.MethodHead, pc.urlPath)
				reqHead.Header.Set("Accept-Encoding", "gzip")
				pubHandler.ServeHTTP(recHead, reqHead)
				if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 || recHead.Header().Get("Content-Encoding") != "gzip" || recHead.Header().Get("Content-Length") != strconv.Itoa(recGz.Body.Len()) {
					t.Fatalf("HEAD %s mismatch: code=%d body=%d enc=%q cl=%q", pc.urlPath, recHead.Code, recHead.Body.Len(), recHead.Header().Get("Content-Encoding"), recHead.Header().Get("Content-Length"))
				}

				// Range request -> 206 Partial Content uncompressed
				recRange := httptest.NewRecorder()
				reqRange := newReq(http.MethodGet, pc.urlPath)
				reqRange.Header.Set("Accept-Encoding", "gzip")
				reqRange.Header.Set("Range", "bytes=0-63")
				pubHandler.ServeHTTP(recRange, reqRange)
				if recRange.Code != http.StatusPartialContent || recRange.Header().Get("Content-Encoding") != "" || !bytes.Equal(recRange.Body.Bytes(), wantRaw[:64]) {
					t.Fatalf("Range GET %s failed: code=%d enc=%q len=%d", pc.urlPath, recRange.Code, recRange.Header().Get("Content-Encoding"), recRange.Body.Len())
				}
			}

			// POST on static asset -> 405 Method Not Allowed
			recPost := httptest.NewRecorder()
			pubHandler.ServeHTTP(recPost, newReq(http.MethodPost, "/assets/monitor.js"))
			if recPost.Code != http.StatusMethodNotAllowed || recPost.Header().Get("Allow") != "GET, HEAD" {
				t.Fatalf("POST /assets/monitor.js expected 405 Allow='GET, HEAD', got %d allow=%q", recPost.Code, recPost.Header().Get("Allow"))
			}

			// 3. Deduplicated fonts: 200 + font/woff2 + immutable + identical ETag/bytes + NOT gzipped on BOTH publicMux & adminMux!
			for _, font := range scSharedFontAssets {
				wantFont, err := fs.ReadFile(webRoot, path.Join("public/assets", font))
				if err != nil {
					t.Fatalf("read canonical font %s failed: %v", font, err)
				}
				var refETag string
				endpoints := []struct {
					label string
					h     http.Handler
					p     string
				}{
					{"public /assets", pubHandler, "/assets/" + font},
					{"admin /assets", admHandler, "/assets/" + font},
					{"admin <adminPath>/assets", admHandler, mode.adminPath + "/assets/" + font},
				}
				for _, ep := range endpoints {
					rec := httptest.NewRecorder()
					req := newReq(http.MethodGet, ep.p)
					req.Header.Set("Accept-Encoding", "gzip")
					ep.h.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("%s (%s) expected 200, got %d", ep.label, ep.p, rec.Code)
					}
					if ct := rec.Header().Get("Content-Type"); ct != "font/woff2" {
						t.Fatalf("%s expected Content-Type=font/woff2, got %q", ep.label, ct)
					}
					if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
						t.Fatalf("%s expected immutable Cache-Control, got %q", ep.label, cc)
					}
					if enc := rec.Header().Get("Content-Encoding"); enc != "" {
						t.Fatalf("%s woff2 must not be gzip-encoded, got %q", ep.label, enc)
					}
					if !bytes.Equal(rec.Body.Bytes(), wantFont) {
						t.Fatalf("%s font bytes mismatch", ep.label)
					}
					etag := rec.Header().Get("ETag")
					if refETag == "" {
						refETag = etag
					} else if etag != refETag {
						t.Fatalf("%s font ETag %q != canonical %q", ep.label, etag, refETag)
					}

					rec304 := httptest.NewRecorder()
					req304 := newReq(http.MethodGet, ep.p)
					req304.Header.Set("If-None-Match", etag)
					ep.h.ServeHTTP(rec304, req304)
					if rec304.Code != http.StatusNotModified {
						t.Fatalf("%s If-None-Match expected 304, got %d", ep.label, rec304.Code)
					}
				}
			}

			// 4. Shared OFL licenses: served on BOTH /assets/<lic> and <adminPath>/<lic> with identical bytes & ETag.
			for _, lic := range scSharedLicenseAssets {
				recPub := httptest.NewRecorder()
				pubHandler.ServeHTTP(recPub, newReq(http.MethodGet, "/assets/"+lic))
				recAdm := httptest.NewRecorder()
				admHandler.ServeHTTP(recAdm, newReq(http.MethodGet, mode.adminPath+"/"+lic))
				if recPub.Code != http.StatusOK || recAdm.Code != http.StatusOK {
					t.Fatalf("license %s expected 200 on public and admin, got pub=%d adm=%d", lic, recPub.Code, recAdm.Code)
				}
				if recPub.Header().Get("ETag") != recAdm.Header().Get("ETag") || !bytes.Equal(recPub.Body.Bytes(), recAdm.Body.Bytes()) {
					t.Fatalf("license %s mismatch between public and admin", lic)
				}
			}

			// 5. Admin Vite content-hashed assets get immutable caching + precompressed gzip; unhashed theme-boot.js stays revalidated & uncompressed (<1024B).
			for _, name := range []string{hashedAdminJS, hashedAdminCSS} {
				rec := httptest.NewRecorder()
				req := newReq(http.MethodGet, mode.adminPath+"/assets/"+name)
				req.Header.Set("Accept-Encoding", "gzip")
				admHandler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("admin hashed asset %s expected 200, got %d", name, rec.Code)
				}
				if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
					t.Fatalf("admin hashed asset %s expected immutable Cache-Control, got %q", name, cc)
				}
				if rec.Header().Get("Content-Encoding") != "gzip" || rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
					t.Fatalf("admin hashed asset %s expected precompressed gzip with exact Content-Length, enc=%q cl=%q len=%d", name, rec.Header().Get("Content-Encoding"), rec.Header().Get("Content-Length"), rec.Body.Len())
				}
				assertSingleVaryAcceptEncoding(t, name, rec.Header())
			}

			recBoot := httptest.NewRecorder()
			reqBoot := newReq(http.MethodGet, mode.adminPath+"/assets/theme-boot.js")
			reqBoot.Header.Set("Accept-Encoding", "gzip")
			admHandler.ServeHTTP(recBoot, reqBoot)
			if recBoot.Code != http.StatusOK || recBoot.Header().Get("Cache-Control") != "public, max-age=0, must-revalidate" || recBoot.Header().Get("Content-Encoding") != "" {
				t.Fatalf("theme-boot.js expected 200 revalidated uncompressed (<1024B), got code=%d cc=%q enc=%q", recBoot.Code, recBoot.Header().Get("Cache-Control"), recBoot.Header().Get("Content-Encoding"))
			}
		})
	}
}
