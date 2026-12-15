package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xray-panel-server/internal/models"
)

// ubuntuNginxVersion is a stock Ubuntu nginx 1.28.3 `nginx -V`:
// http_v2 present with no http_grpc_module token anywhere (grpc is
// statically built in with v2), stream as a dynamic module with
// ssl_preread compiled into it. Substring detection false-blocked
// this nginx in http mode.
const ubuntuNginxVersion = "nginx version: nginx/1.28.3 (Ubuntu)\n" +
	"built with OpenSSL 3.5.5\n" +
	"TLS SNI support enabled\n" +
	"configure arguments: --with-cc-opt='-g -O2 -Werror=implicit-function-declaration -fPIC' " +
	"--prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf " +
	"--modules-path=/usr/lib/nginx/modules --with-compat --with-pcre-jit " +
	"--with-http_ssl_module --with-http_v2_module --with-http_v3_module " +
	"--with-stream_ssl_module --with-stream_ssl_preread_module --with-stream_realip_module " +
	"--with-http_geoip_module=dynamic --with-mail=dynamic --with-stream=dynamic " +
	"--with-stream_geoip_module=dynamic"

func TestParseNginxModulesUbuntu(t *testing.T) {
	mods := ParseNginxModules(ubuntuNginxVersion)
	if !mods.HTTPV2 || mods.HTTPV2Dynamic || mods.HTTPV2Disabled {
		t.Fatalf("http_v2 state: %+v", mods)
	}
	if !mods.HTTPGRPC || mods.HTTPGRPCExplicit || mods.HTTPGRPCDisabled {
		t.Fatalf("grpc must be implied by http_v2: %+v", mods)
	}
	if !mods.Stream || !mods.StreamDynamic {
		t.Fatalf("stream must be dynamic: %+v", mods)
	}
	if !mods.StreamSSLPreread || mods.StreamSSLPrereadDynamic {
		t.Fatalf("ssl_preread state: %+v", mods)
	}
}

func TestParseNginxModulesQuotedValuesDoNotFakeFlags(t *testing.T) {
	// Flag names inside a quoted --with-cc-opt value are compiler
	// flags, not configure module flags, in either direction.
	version := "nginx version: nginx/1.27.0\nconfigure arguments: " +
		"--with-cc-opt='-DFAKE --with-http_v2_module --with-stream_ssl_preread_module' " +
		"--with-ld-opt=\"--without-http_grpc_module\" --prefix=/usr/share/nginx"
	mods := ParseNginxModules(version)
	if mods.HTTPV2 || mods.HTTPGRPC || mods.StreamSSLPreread || mods.HTTPGRPCDisabled {
		t.Fatalf("quoted substrings must not count as flags: %+v", mods)
	}

	version = "configure arguments: --with-cc-opt='--without-http_v2_module --without-http_grpc_module' " +
		"--with-http_v2_module"
	mods = ParseNginxModules(version)
	if !mods.HTTPV2 || !mods.HTTPGRPC || mods.HTTPV2Disabled || mods.HTTPGRPCDisabled {
		t.Fatalf("quoted --without-* must not hide real flags: %+v", mods)
	}
}

func TestParseNginxModulesDynamicForms(t *testing.T) {
	mods := ParseNginxModules("configure arguments: --with-http_v2_module=dynamic " +
		"--with-http_grpc_module=dynamic --with-stream=dynamic --with-stream_ssl_preread_module=dynamic")
	if !mods.HTTPV2 || !mods.HTTPV2Dynamic || !mods.HTTPGRPC || !mods.HTTPGRPCDynamic || !mods.HTTPGRPCExplicit {
		t.Fatalf("dynamic http modules: %+v", mods)
	}
	if !mods.StreamDynamic || !mods.StreamSSLPreread || !mods.StreamSSLPrereadDynamic {
		t.Fatalf("dynamic stream modules: %+v", mods)
	}
}

// moduleTestGenerator builds a generator rooted in a temp dir whose
// main config is mainConf (probe skipped: test_cmd disabled).
func moduleTestGenerator(t *testing.T, mainConf string) (*ConfigGenerator, string) {
	t.Helper()
	tmpDir := t.TempDir()
	confDir := filepath.Join(tmpDir, "conf.d")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatal(err)
	}
	mainPath := filepath.Join(tmpDir, "nginx.conf")
	if err := os.WriteFile(mainPath, []byte(mainConf), 0644); err != nil {
		t.Fatal(err)
	}
	gen := NewGenerator(confDir, filepath.Join(tmpDir, "stream.d"), mainPath)
	gen.SetTestCmd("true")
	gen.SetReloadCmd("true")
	return gen, tmpDir
}

func TestCheckFrontModeModulesUbuntuHTTP(t *testing.T) {
	gen, _ := moduleTestGenerator(t, "events {}\nhttp {}\n")
	check := gen.CheckFrontModeModules(models.FrontModeHTTP, ubuntuNginxVersion)
	if check.Status != "ok" {
		t.Fatalf("stock Ubuntu nginx must pass http module check: %+v", check)
	}
	if !strings.Contains(strings.Join(check.Details, "\n"), "默认静态编入") {
		t.Fatalf("details must explain implied grpc: %v", check.Details)
	}
}

func TestCheckFrontModeModulesHTTPMissing(t *testing.T) {
	gen, _ := moduleTestGenerator(t, "events {}\nhttp {}\n")

	// Explicitly disabled grpc is a true miss even with http_v2.
	check := gen.CheckFrontModeModules(models.FrontModeHTTP,
		"configure arguments: --with-http_v2_module --without-http_grpc_module")
	if check.Status != "error" || !strings.Contains(check.Message, "http_grpc_module") {
		t.Fatalf("--without-http_grpc_module must block: %+v", check)
	}
	details := strings.Join(check.Details, "\n")
	if !strings.Contains(details, "apt install nginx") ||
		strings.Contains(details, "libnginx-mod-http-grpc") {
		t.Fatalf("guidance must point at apt install nginx, no nonexistent grpc package: %v", check.Details)
	}

	// No http_v2 at all: grpc is unavailable too.
	for _, version := range []string{
		"configure arguments: --with-stream --with-stream_ssl_preread_module",
		"configure arguments: --without-http_v2_module --with-http_grpc_module",
	} {
		check = gen.CheckFrontModeModules(models.FrontModeHTTP, version)
		if check.Status != "error" || !strings.Contains(check.Message, "http_v2_module") {
			t.Fatalf("missing http_v2 must block (%s): %+v", version, check)
		}
		if !strings.Contains(strings.Join(check.Details, "\n"), "apt install nginx") {
			t.Fatalf("missing http_v2 guidance: %v", check.Details)
		}
	}

	// Explicit grpc + v2 passes.
	check = gen.CheckFrontModeModules(models.FrontModeHTTP,
		"configure arguments: --with-http_v2_module --with-http_grpc_module")
	if check.Status != "ok" {
		t.Fatalf("explicit grpc must pass: %+v", check)
	}
}

func TestCheckFrontModeModulesStreamDynamicLoadModule(t *testing.T) {
	// Dynamic stream with modules-enabled load_module: passes.
	gen, tmpDir := moduleTestGenerator(t, "")
	modulesDir := filepath.Join(tmpDir, "modules-enabled")
	if err := os.MkdirAll(modulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modulesDir, "50-mod-stream.conf"),
		[]byte("load_module /usr/lib/nginx/modules/ngx_stream_module.so;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	mainConf := "include " + filepath.Join(modulesDir, "*.conf") + ";\nevents {}\nhttp {}\nstream {}\n"
	if err := os.WriteFile(gen.MainConfig(), []byte(mainConf), 0644); err != nil {
		t.Fatal(err)
	}
	check := gen.CheckFrontModeModules(models.FrontModeStream, ubuntuNginxVersion)
	if check.Status != "ok" {
		t.Fatalf("dynamic stream with load_module must pass: %+v", check)
	}

	// Same nginx, no load_module anywhere in the include chain:
	// compiled but not loaded, with the libnginx-mod-stream hint —
	// never reported as a missing/uncompiled module.
	gen2, _ := moduleTestGenerator(t, "events {}\nhttp {}\nstream {}\n")
	check = gen2.CheckFrontModeModules(models.FrontModeStream, ubuntuNginxVersion)
	if check.Status != "error" {
		t.Fatalf("dynamic stream without load_module must block: %+v", check)
	}
	joined := check.Message + "\n" + strings.Join(check.Details, "\n")
	if !strings.Contains(joined, "未 load_module 加载") ||
		!strings.Contains(joined, "apt install libnginx-mod-stream") ||
		!strings.Contains(joined, "modules-enabled") {
		t.Fatalf("not-loaded guidance missing: %s", joined)
	}
	if strings.Contains(joined, "缺少 stream_ssl_preread_module") {
		t.Fatalf("compiled-but-not-loaded must not be reported as missing module: %s", joined)
	}

	// Relative modules-enabled include (resolved from the main
	// config dir) with a relative load_module argument also counts.
	gen3, tmpDir3 := moduleTestGenerator(t,
		"include modules-enabled/*.conf;\nevents {}\nhttp {}\nstream {}\n")
	modulesDir3 := filepath.Join(tmpDir3, "modules-enabled")
	if err := os.MkdirAll(modulesDir3, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modulesDir3, "50-mod-stream.conf"),
		[]byte("load_module modules/ngx_stream_module.so;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if check := gen3.CheckFrontModeModules(models.FrontModeStream, ubuntuNginxVersion); check.Status != "ok" {
		t.Fatalf("relative modules-enabled include must be followed: %+v", check)
	}
}

func TestCheckFrontModeModulesStreamStaticAndMissing(t *testing.T) {
	gen, _ := moduleTestGenerator(t, "events {}\nhttp {}\nstream {}\n")

	check := gen.CheckFrontModeModules(models.FrontModeStream,
		"configure arguments: --with-stream --with-stream_ssl_preread_module --with-http_v2_module")
	if check.Status != "ok" {
		t.Fatalf("static stream must pass without load_module: %+v", check)
	}

	check = gen.CheckFrontModeModules(models.FrontModeStream,
		"configure arguments: --with-stream --with-http_v2_module")
	if check.Status != "error" || !strings.Contains(check.Message, "stream_ssl_preread_module") {
		t.Fatalf("missing ssl_preread must block: %+v", check)
	}
	if !strings.Contains(strings.Join(check.Details, "\n"), "libnginx-mod-stream") {
		t.Fatalf("missing ssl_preread guidance: %v", check.Details)
	}
}

// probeGenerator returns a generator whose test_cmd is a fake nginx
// script, so the grpc_pass probe actually runs (not skipped).
func probeGenerator(t *testing.T, script string) *ConfigGenerator {
	t.Helper()
	gen, tmpDir := moduleTestGenerator(t, "events {}\nhttp {}\n")
	scriptPath := filepath.Join(tmpDir, "fake-nginx.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	gen.SetTestCmd(scriptPath + " -t")
	return gen
}

func TestCheckFrontModeModulesGRPCProbe(t *testing.T) {
	const version = "configure arguments: --with-http_v2_module"

	// Probe confirms grpc_pass: ok.
	gen := probeGenerator(t, "#!/bin/sh\nexit 0\n")
	if check := gen.CheckFrontModeModules(models.FrontModeHTTP, version); check.Status != "ok" ||
		!strings.Contains(strings.Join(check.Details, "\n"), "隔离探测通过") {
		t.Fatalf("passing probe must be ok: %+v", check)
	}

	// Unknown directive grpc_pass: truly missing, blocks.
	gen = probeGenerator(t, "#!/bin/sh\necho 'nginx: [emerg] unknown directive \"grpc_pass\" in /tmp/x:1' >&2\nexit 1\n")
	check := gen.CheckFrontModeModules(models.FrontModeHTTP, version)
	if check.Status != "error" || !strings.Contains(check.Message, "grpc_pass") {
		t.Fatalf("unknown directive grpc_pass must block: %+v", check)
	}
	if !strings.Contains(strings.Join(check.Details, "\n"), "apt install nginx") {
		t.Fatalf("probe-missing guidance: %v", check.Details)
	}

	// Any other probe failure is inconclusive: warning, not a
	// missing-module block.
	gen = probeGenerator(t, "#!/bin/sh\necho 'nginx: [emerg] boom' >&2\nexit 1\n")
	check = gen.CheckFrontModeModules(models.FrontModeHTTP, version)
	if check.Status != "warning" {
		t.Fatalf("inconclusive probe must warn, not block: %+v", check)
	}

	// The probe config is isolated: temp -c file carrying grpc_pass,
	// pid/error_log redirected into the temp dir.
	gen = probeGenerator(t, "#!/bin/sh\n"+
		"for a in \"$@\"; do echo \"arg=$a\"; done > \"$PROBE_LOG\"\n"+
		"prev=''; for a in \"$@\"; do if [ \"$prev\" = -c ]; then cat \"$a\" >> \"$PROBE_LOG\"; fi; prev=\"$a\"; done\n"+
		"exit 0\n")
	logPath := filepath.Join(t.TempDir(), "probe.log")
	t.Setenv("PROBE_LOG", logPath)
	if check := gen.CheckFrontModeModules(models.FrontModeHTTP, version); check.Status != "ok" {
		t.Fatalf("probe script run: %+v", check)
	}
	logRaw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(logRaw)
	for _, want := range []string{"arg=-t", "arg=-c", "grpc_pass grpc://127.0.0.1:9;", "pid ", "error_log "} {
		if !strings.Contains(log, want) {
			t.Fatalf("probe invocation missing %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, gen.MainConfig()) {
		t.Fatalf("probe must not touch the live main config:\n%s", log)
	}
}
