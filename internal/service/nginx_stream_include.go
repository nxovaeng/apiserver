package service

import (
	"xray-panel-server/internal/dto"
)

// The nginx stream include endpoints expose the managed-marker-block
// fix for the main nginx.conf: 443 sharing only works when the main
// config carries `stream { include <stream_dir>/*.conf; }`, and until
// now a missing include only surfaced as a warning. Status/preview are
// read-only; apply is a write operation and is recorded by the audit
// middleware like every other POST.

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// GetNginxStreamIncludeStatus handles GET /api/v1/nginx/stream-include.
func (s *SystemService) GetNginxStreamIncludeStatus() (*dto.NginxStreamIncludeStatusResponse, error) {
	if s.nginxGen == nil {
		return nil, NewInternalError("Nginx generator not configured", nil)
	}
	st := s.nginxGen.StreamIncludeStatus()
	return &dto.NginxStreamIncludeStatusResponse{
		Status:     st.Status,
		MainConfig: st.MainConfig,
		StreamDir:  st.StreamDir,
		Managed:    st.Managed,
		Conflicts:  nonNilStrings(st.Conflicts),
		Warnings:   nonNilStrings(st.Warnings),
		Message:    st.Message,
	}, nil
}

// PreviewNginxStreamInclude handles GET
// /api/v1/nginx/stream-include/preview (no file is written).
func (s *SystemService) PreviewNginxStreamInclude() (*dto.NginxStreamIncludePreviewResponse, error) {
	if s.nginxGen == nil {
		return nil, NewInternalError("Nginx generator not configured", nil)
	}
	p := s.nginxGen.PreviewStreamInclude()
	return &dto.NginxStreamIncludePreviewResponse{
		Status:         p.Status,
		MainConfig:     p.MainConfig,
		Diff:           p.Diff,
		Snippet:        p.Snippet,
		InsertPosition: p.InsertPosition,
		Conflicts:      nonNilStrings(p.Conflicts),
		Warnings:       nonNilStrings(p.Warnings),
		Message:        p.Message,
	}, nil
}

// ApplyNginxStreamInclude handles POST
// /api/v1/nginx/stream-include/apply. Domain outcomes (already ready,
// conflict, unknown, nginx -t rollback, reload failure) come back in
// the response body with applied/reloaded flags rather than as HTTP
// errors, so the desktop can render status/message uniformly.
func (s *SystemService) ApplyNginxStreamInclude() (*dto.NginxStreamIncludeApplyResponse, error) {
	if s.nginxGen == nil {
		return nil, NewInternalError("Nginx generator not configured", nil)
	}
	r := s.nginxGen.ApplyStreamInclude()
	return &dto.NginxStreamIncludeApplyResponse{
		Status:     r.Status,
		Applied:    r.Applied,
		MainConfig: r.MainConfig,
		BackupPath: r.BackupPath,
		Reloaded:   r.Reloaded,
		Warnings:   nonNilStrings(r.Warnings),
		Message:    r.Message,
	}, nil
}
