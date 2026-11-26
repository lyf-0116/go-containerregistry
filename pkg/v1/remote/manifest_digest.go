// Copyright 2026 Google LLC All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package remote

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/google/go-containerregistry/pkg/logs"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func declaredManifestSize(resp *http.Response) (int64, error) {
	if raw := resp.Header.Get("Content-Length"); raw != "" {
		size, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || size < 0 {
			return -1, fmt.Errorf("invalid Content-Length header %q", raw)
		}
		return size, nil
	}
	// http.Response uses -1 for an unknown length, but hand-built test
	// responses may leave the zero value. Treat zero without a header as
	// unknown rather than claiming an empty body was declared.
	if resp.ContentLength > 0 {
		return resp.ContentLength, nil
	}
	return -1, nil
}

type schema1SignatureEnvelope struct {
	Signatures []struct {
		Protected string `json:"protected"`
	} `json:"signatures"`
}

type schema1ProtectedHeader struct {
	FormatLength int    `json:"formatLength"`
	FormatTail   string `json:"formatTail"`
}

// canonicalSchema1Manifest reconstructs the bytes that Docker used when
// calculating a signed schema1 manifest's digest. The JWS protected header
// records where the signed JSON prefix ends and the closing JSON tail is.
// This is intentionally a byte-level reconstruction rather than json.Marshal of
// a decoded value: old registry digests depend on the exact indentation and
// field representation produced by libtrust.
func canonicalSchema1Manifest(manifest []byte) ([]byte, error) {
	var envelope schema1SignatureEnvelope
	if err := json.Unmarshal(manifest, &envelope); err != nil {
		return nil, fmt.Errorf("unmarshal schema1 signatures: %w", err)
	}
	if len(envelope.Signatures) == 0 {
		return nil, fmt.Errorf("signed schema1 manifest has no signatures")
	}

	protectedBytes, err := decodeJoseBase64(envelope.Signatures[0].Protected)
	if err != nil {
		return nil, fmt.Errorf("decode schema1 protected header: %w", err)
	}

	var protected schema1ProtectedHeader
	if err := json.Unmarshal(protectedBytes, &protected); err != nil {
		return nil, fmt.Errorf("unmarshal schema1 protected header: %w", err)
	}
	if protected.FormatLength < 0 || protected.FormatLength > len(manifest) {
		return nil, fmt.Errorf("schema1 formatLength %d is outside manifest of %d bytes", protected.FormatLength, len(manifest))
	}

	tail, err := decodeJoseBase64(protected.FormatTail)
	if err != nil {
		return nil, fmt.Errorf("decode schema1 formatTail: %w", err)
	}

	canonical := make([]byte, protected.FormatLength+len(tail))
	copy(canonical, manifest[:protected.FormatLength])
	copy(canonical[protected.FormatLength:], tail)
	if !json.Valid(canonical) {
		return nil, fmt.Errorf("reconstructed schema1 manifest is not valid JSON")
	}

	return canonical, nil
}

func decodeJoseBase64(value string) ([]byte, error) {
	switch len(value) % 4 {
	case 0:
	case 2:
		value += "=="
	case 3:
		value += "="
	default:
		return nil, fmt.Errorf("illegal base64url string length %d", len(value))
	}
	return base64.URLEncoding.DecodeString(value)
}

func hashManifestBytes(algorithm string, manifest []byte) (v1.Hash, error) {
	hasher, err := v1.Hasher(algorithm)
	if err != nil {
		return v1.Hash{}, err
	}
	hasher.Write(manifest)
	return v1.Hash{
		Algorithm: algorithm,
		Hex:       fmt.Sprintf("%x", hasher.Sum(nil)),
	}, nil
}

// crossCheckContentDigestHeader records, but does not otherwise trust, the
// registry's digest header. Digest references are verified from body bytes by
// fetchManifest before a descriptor is returned.
func crossCheckContentDigestHeader(headerValue string, requestURL url.URL, manifest []byte, manifestDigest v1.Hash) {
	if headerValue == "" {
		return
	}

	headerDigest, err := v1.NewHash(headerValue)
	if err != nil {
		logs.Warn.Printf("Failed to parse Docker-Content-Digest header %q for GET %s: %v", headerValue, requestURL.String(), err)
		return
	}

	computedDigest := manifestDigest
	if headerDigest.Algorithm != manifestDigest.Algorithm {
		computedDigest, err = hashManifestBytes(headerDigest.Algorithm, manifest)
		if err != nil {
			logs.Warn.Printf("Failed to cross-check Docker-Content-Digest header %q for GET %s: %v", headerValue, requestURL.String(), err)
			return
		}
	}

	if computedDigest != headerDigest {
		logs.Warn.Printf("Docker-Content-Digest header %q does not match manifest digest %q for GET %s", headerDigest, computedDigest, requestURL.String())
	}
}
