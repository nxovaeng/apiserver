package utils

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// DownloadVerified downloads url to a temp file under dir, streaming the
// body through a SHA-256 hasher with a maxBytes cap. The digest is verified
// before the path is returned; on any failure — including a digest mismatch
// or an over-limit body — the temp file is removed and an error returned.
// The caller owns the returned file and must remove it when done.
//
// An empty expectedSHA256 is refused: every production download must pin a
// digest, the same stance as the acme.sh installer. This keeps a compromised
// or swapped upstream artifact from ever being executed or installed.
func DownloadVerified(ctx context.Context, client *http.Client, url, expectedSHA256 string, maxBytes int64, dir, pattern string) (string, error) {
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if expectedSHA256 == "" {
		return "", fmt.Errorf("拒绝下载 %s：未提供 SHA-256，无法校验安装包完整性", url)
	}
	if client == nil {
		client = &http.Client{Timeout: 90 * time.Second}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("构造下载请求失败 (%s): %w", url, err)
	}
	req.Header.Set("User-Agent", "xray-panel-server")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("下载失败 (%s): %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		snippetBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("下载返回 HTTP %d (%s): %s", resp.StatusCode, url, strings.TrimSpace(string(snippetBytes)))
	}

	tmpFile, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("创建下载临时文件失败: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	hasher := sha256.New()
	// LimitReader(maxBytes+1) lets an over-limit body be detected: a
	// conforming body never writes more than maxBytes.
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, maxBytes+1))
	closeErr := tmpFile.Close()
	if copyErr != nil {
		cleanup()
		return "", fmt.Errorf("下载失败 (%s): %w", url, copyErr)
	}
	if closeErr != nil {
		cleanup()
		return "", fmt.Errorf("保存下载文件失败: %w", closeErr)
	}
	if written > maxBytes {
		cleanup()
		return "", fmt.Errorf("下载文件超过大小限制 (%d 字节): %s", maxBytes, url)
	}
	actualSHA256 := hex.EncodeToString(hasher.Sum(nil))
	if actualSHA256 != expectedSHA256 {
		cleanup()
		return "", fmt.Errorf("下载文件 SHA-256 校验失败 (%s)：期望 %s，实际 %s（安装包可能被篡改或版本已变更，请更新 pin）", url, expectedSHA256, actualSHA256)
	}
	return tmpPath, nil
}
