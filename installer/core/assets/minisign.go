// SPDX-License-Identifier: AGPL-3.0-only

package assets

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// VerifyMinisign проверяет minisign-подпись (Ed25519) на чистом Go.
// pubKey и signature — содержимое файлов .pub и .minisig.
func VerifyMinisign(pubKey, signature, data []byte) error {
	keyID, publicKey, err := parseMinisignKey(pubKey)
	if err != nil {
		return err
	}
	sigID, sig, alg, trustedComment, globalSig, err := parseMinisignSignature(signature)
	if err != nil {
		return err
	}
	if !bytes.Equal(keyID, sigID) {
		return fmt.Errorf("assets: minisign: key id не совпадает")
	}
	payload := data
	switch alg {
	case "Ed":
		// legacy: подпись по сырым данным
	case "ED":
		// современный формат minisign: Blake2b-512 от данных
		sum := blake2b.Sum512(data)
		payload = sum[:]
	default:
		return fmt.Errorf("assets: minisign: неизвестный алгоритм %q", alg)
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), payload, sig) {
		return fmt.Errorf("assets: minisign: подпись неверна")
	}
	if len(globalSig) > 0 && trustedComment != "" {
		globalData := append(append([]byte{}, sig...), []byte(trustedComment)...)
		if !ed25519.Verify(ed25519.PublicKey(publicKey), globalData, globalSig) {
			return fmt.Errorf("assets: minisign: global signature неверна")
		}
	}
	return nil
}

func parseMinisignKey(data []byte) ([]byte, []byte, error) {
	line := firstBase64Line(data)
	raw, err := base64.StdEncoding.DecodeString(line)
	if err != nil {
		return nil, nil, fmt.Errorf("assets: minisign: ключ не base64: %w", err)
	}
	if len(raw) != 42 || string(raw[:2]) != "Ed" {
		return nil, nil, fmt.Errorf("assets: minisign: неожиданный формат ключа")
	}
	return raw[2:10], raw[10:42], nil
}

func parseMinisignSignature(data []byte) (keyID, sig []byte, alg, trustedComment string, globalSig []byte, err error) {
	lines := nonEmptyLines(data)
	if len(lines) < 2 {
		return nil, nil, "", "", nil, fmt.Errorf("assets: minisign: подпись слишком короткая")
	}
	raw, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil {
		return nil, nil, "", "", nil, fmt.Errorf("assets: minisign: подпись не base64: %w", err)
	}
	if len(raw) != 74 || (string(raw[:2]) != "Ed" && string(raw[:2]) != "ED") {
		return nil, nil, "", "", nil, fmt.Errorf("assets: minisign: неожиданный формат подписи")
	}
	alg = string(raw[:2])
	keyID = raw[2:10]
	sig = raw[10:74]
	if len(lines) >= 4 {
		for _, line := range lines[2:] {
			if strings.HasPrefix(line, "trusted comment: ") {
				trustedComment = strings.TrimPrefix(line, "trusted comment: ")
				break
			}
		}
		if globalSig, err = base64.StdEncoding.DecodeString(lines[len(lines)-1]); err != nil {
			return nil, nil, "", "", nil, fmt.Errorf("assets: minisign: global signature не base64: %w", err)
		}
	}
	return keyID, sig, alg, trustedComment, globalSig, nil
}

func firstBase64Line(data []byte) string {
	for _, line := range nonEmptyLines(data) {
		if strings.HasPrefix(line, "untrusted comment:") || strings.HasPrefix(line, "trusted comment:") {
			continue
		}
		return line
	}
	return ""
}

func nonEmptyLines(data []byte) []string {
	raw := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	lines := make([]string, 0, len(raw))
	for _, line := range raw {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
