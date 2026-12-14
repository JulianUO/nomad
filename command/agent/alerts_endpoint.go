// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"net/http"
	"strings"

	"github.com/hashicorp/nomad/nomad/structs"
)

// AlertsListRequest handles /v1/alerts.
func (s *HTTPServer) AlertsListRequest(resp http.ResponseWriter, req *http.Request) (any, error) {
	if req.Method != http.MethodGet {
		return nil, CodedError(http.StatusMethodNotAllowed, ErrInvalidMethod)
	}
	args := structs.AlertListRequest{Type: req.URL.Query().Get("type")}
	if s.parse(resp, req, &args.Region, &args.QueryOptions) {
		return nil, nil
	}
	var out structs.AlertListResponse
	if err := s.agent.RPC("Alerts.List", &args, &out); err != nil {
		return nil, err
	}
	setMeta(resp, &out.QueryMeta)
	if out.Alerts == nil {
		out.Alerts = make([]*structs.Alert, 0)
	}
	return out.Alerts, nil
}

// AlertSpecificRequest handles /v1/alert/<id>.
func (s *HTTPServer) AlertSpecificRequest(resp http.ResponseWriter, req *http.Request) (any, error) {
	if req.Method != http.MethodGet {
		return nil, CodedError(http.StatusMethodNotAllowed, ErrInvalidMethod)
	}
	id := strings.TrimPrefix(req.URL.Path, "/v1/alert/")
	if id == "" {
		return nil, CodedError(http.StatusBadRequest, "missing alert ID")
	}
	args := structs.AlertSpecificRequest{AlertID: id}
	if s.parse(resp, req, &args.Region, &args.QueryOptions) {
		return nil, nil
	}
	var out structs.SingleAlertResponse
	if err := s.agent.RPC("Alerts.GetAlert", &args, &out); err != nil {
		return nil, err
	}
	setMeta(resp, &out.QueryMeta)
	if out.Alert == nil {
		return nil, CodedError(http.StatusNotFound, "alert not found")
	}
	return out.Alert, nil
}

// AlertWebhooksRequest handles /v1/alerts/webhooks: list with GET, create or
// update with PUT/POST.
func (s *HTTPServer) AlertWebhooksRequest(resp http.ResponseWriter, req *http.Request) (any, error) {
	switch req.Method {
	case http.MethodGet:
		args := structs.AlertWebhookListRequest{}
		if s.parse(resp, req, &args.Region, &args.QueryOptions) {
			return nil, nil
		}
		var out structs.AlertWebhookListResponse
		if err := s.agent.RPC("Alerts.ListWebhooks", &args, &out); err != nil {
			return nil, err
		}
		setMeta(resp, &out.QueryMeta)
		if out.Webhooks == nil {
			out.Webhooks = make([]*structs.AlertWebhook, 0)
		}
		return out.Webhooks, nil
	case http.MethodPut, http.MethodPost:
		return s.alertWebhookUpsert(resp, req, "")
	default:
		return nil, CodedError(http.StatusMethodNotAllowed, ErrInvalidMethod)
	}
}

// AlertWebhookSpecificRequest handles /v1/alerts/webhook/<id> and
// /v1/alerts/webhook/<id>/test. The ID may also be the webhook name.
func (s *HTTPServer) AlertWebhookSpecificRequest(resp http.ResponseWriter, req *http.Request) (any, error) {
	path := strings.TrimPrefix(req.URL.Path, "/v1/alerts/webhook/")
	if id, ok := strings.CutSuffix(path, "/test"); ok {
		if req.Method != http.MethodPut && req.Method != http.MethodPost {
			return nil, CodedError(http.StatusMethodNotAllowed, ErrInvalidMethod)
		}
		args := structs.AlertWebhookTestRequest{WebhookID: id}
		s.parseWriteRequest(req, &args.WriteRequest)
		var out structs.AlertWebhookTestResponse
		if err := s.agent.RPC("Alerts.TestWebhook", &args, &out); err != nil {
			return nil, err
		}
		return out.Delivery, nil
	}
	if path == "" {
		return nil, CodedError(http.StatusBadRequest, "missing webhook ID")
	}

	switch req.Method {
	case http.MethodGet:
		args := structs.AlertWebhookSpecificRequest{WebhookID: path}
		if s.parse(resp, req, &args.Region, &args.QueryOptions) {
			return nil, nil
		}
		var out structs.SingleAlertWebhookResponse
		if err := s.agent.RPC("Alerts.GetWebhook", &args, &out); err != nil {
			return nil, err
		}
		setMeta(resp, &out.QueryMeta)
		if out.Webhook == nil {
			return nil, CodedError(http.StatusNotFound, "alert webhook not found")
		}
		return out.Webhook, nil
	case http.MethodPut, http.MethodPost:
		return s.alertWebhookUpsert(resp, req, path)
	case http.MethodDelete:
		args := structs.AlertWebhookDeleteRequest{WebhookIDs: []string{path}}
		s.parseWriteRequest(req, &args.WriteRequest)
		var out structs.GenericResponse
		if err := s.agent.RPC("Alerts.DeleteWebhooks", &args, &out); err != nil {
			return nil, err
		}
		setIndex(resp, out.Index)
		return nil, nil
	default:
		return nil, CodedError(http.StatusMethodNotAllowed, ErrInvalidMethod)
	}
}

func (s *HTTPServer) alertWebhookUpsert(resp http.ResponseWriter, req *http.Request, id string) (any, error) {
	var hook structs.AlertWebhook
	if err := decodeBody(req, &hook); err != nil {
		return nil, CodedError(http.StatusBadRequest, err.Error())
	}
	if id != "" {
		if hook.ID != "" && hook.ID != id {
			return nil, CodedError(http.StatusBadRequest, "webhook ID does not match request path")
		}
		hook.ID = id
	}
	args := structs.AlertWebhookUpsertRequest{Webhooks: []*structs.AlertWebhook{&hook}}
	s.parseWriteRequest(req, &args.WriteRequest)
	var out structs.AlertWebhookUpsertResponse
	if err := s.agent.RPC("Alerts.UpsertWebhooks", &args, &out); err != nil {
		return nil, err
	}
	setIndex(resp, out.Index)
	if len(out.Webhooks) == 1 {
		return out.Webhooks[0], nil
	}
	return nil, nil
}
