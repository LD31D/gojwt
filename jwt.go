package gojwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

type algorithm string

const HS256 algorithm = "HS256"

type JWT[T any] struct {
	algotithm algorithm
	secret    string
}

type Header struct {
	Alg algorithm
	Typ string
}

func New[T any](algotithm algorithm, secret string) JWT[T] {
	return JWT[T]{
		algotithm: algotithm,
		secret:    secret,
	}
}

func (jwt JWT[T]) sign(data string) string {
	h := hmac.New(sha256.New, []byte(jwt.secret))
	h.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (jwt JWT[T]) Encode(data T) (string, error) {
	header := Header{
		Alg: jwt.algotithm,
		Typ: "JWT",
	}

	headerJSON, _ := json.Marshal(header)
	payloadJSON, _ := json.Marshal(data)

	h := base64.RawURLEncoding.EncodeToString(headerJSON)
	p := base64.RawURLEncoding.EncodeToString(payloadJSON)

	unsigned := h + "." + p
	signed := jwt.sign(unsigned)

	token := unsigned + "." + signed

	return token, nil
}

func (jwt JWT[T]) Decode(token string) (T, error) {
	payload := new(T)

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return *payload, errors.New("invalid token format")
	}

	unsigned := parts[0] + "." + parts[1]
	expectedSig := jwt.sign(unsigned)
	if !hmac.Equal([]byte(parts[2]), []byte(expectedSig)) {
		return *payload, errors.New("invalid signature")
	}

	payloadBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(payloadBytes, payload); err != nil {
		return *payload, err
	}

	return *payload, nil
}
