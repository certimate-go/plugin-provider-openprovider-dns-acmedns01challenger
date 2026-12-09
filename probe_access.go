package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {

	payload, err := json.Marshal(map[string]string{"username": string(access.Username), "password": string(access.Password), "ip": "0.0.0.0"})
	if err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.openprovider.eu/v1/auth/login", bytes.NewReader(payload))
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := accesschecker.HTTPClient()
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}
	var body struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body.Data.Token != "") {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	query, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.openprovider.eu/v1/dns/zones?limit=1", nil)
	if err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	query.Header.Set("Authorization", "Bearer "+body.Data.Token)
	query.Header.Set("Accept", "application/json")
	zones, err := client.Do(query)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer zones.Body.Close()
	if zones.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(zones.StatusCode, "", nil)
	}
	{
		var body struct {
			Data struct {
				Results []json.RawMessage `json:"results"`
			} `json:"data"`
		}
		if err := json.NewDecoder(io.LimitReader(zones.Body, 1<<20)).Decode(&body); err != nil || !(body.Data.Results != nil) {
			return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
		}
	}
	return accesschecker.Passed(nil)
}
