package gojwt

import (
	"strings"
	"testing"
)

const secret = "test_secret_key"

type User struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

func TestJWTEncodeDecode(t *testing.T) {
	jwt := New[User](HS256, secret)

	user := User{ID: 1, Name: "Alice"}

	token, err := jwt.Encode(user)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	decoded, err := jwt.Decode(token)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}

	if decoded.ID != user.ID || decoded.Name != user.Name {
		t.Errorf("Decoded user mismatch: got %+v, want %+v", decoded, user)
	}
}

func TestInvalidTokenFormat(t *testing.T) {
	j := New[User](HS256, secret)

	_, err := j.Decode("invalid.token")
	if err == nil || !strings.Contains(err.Error(), "invalid token format") {
		t.Errorf("expected invalid token format error, got %v", err)
	}
}

func TestInvalidSignature(t *testing.T) {
	jwt := New[User](HS256, secret)
	jwt2 := New[User](HS256, "different-secret")

	user := User{ID: 2, Name: "Bob"}
	token, _ := jwt.Encode(user)

	_, err := jwt2.Decode(token)
	if err == nil || !strings.Contains(err.Error(), "invalid signature") {
		t.Errorf("expected invalid signature error, got %v", err)
	}
}

func TestDecodeInvalidPayload(t *testing.T) {
	jwt := New[User](HS256, secret)

	invalidToken := "eyJhbGciOiJIUzI1NiIsIlR5cCI6IkpXVCJ9.invalid_payload.signature"

	_, err := jwt.Decode(invalidToken)
	if err == nil {
		t.Errorf("expected error for invalid payload, got nil")
	}
}

func TestGenericSupport(t *testing.T) {
	type Product struct {
		Name  string  `json:"name"`
		Price float64 `json:"price"`
	}

	jwt := New[Product](HS256, secret)
	payload := Product{Name: "Book", Price: 9.99}

	token, err := jwt.Encode(payload)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	decoded, err := jwt.Decode(token)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}

	if decoded != payload {
		t.Errorf("Decoded product mismatch: got %+v, want %+v", decoded, payload)
	}
}
