package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/crypto/hkdf"
)

type Req struct {
	URL         string `json:"url"`
	MediaKey    string `json:"mediaKey"`
	FileSha256  string `json:"fileSha256"`
	MimeType    string `json:"mimetype,omitempty"`
}

type Resp struct {
	MimeType string `json:"mimetype"`
	Base64   string `json:"base64"`
	Sha256OK bool   `json:"sha256_ok"`
	Sha256   string `json:"sha256"`
	Size     int    `json:"size"`
}

func pkcs7Unpad(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("empty plaintext")
	}
	pad := int(b[len(b)-1])
	if pad <= 0 || pad > aes.BlockSize || pad > len(b) {
		return nil, fmt.Errorf("bad padding")
	}
	for i := 0; i < pad; i++ {
		if b[len(b)-1-i] != byte(pad) {
			return nil, fmt.Errorf("bad padding bytes")
		}
	}
	return b[:len(b)-pad], nil
}

func sha256B64(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func decryptWA(enc []byte, mediaKey []byte) ([]byte, error) {
	if len(enc) < 10+16 {
		return nil, fmt.Errorf("enc too small")
	}

	macTrunc := enc[len(enc)-10:]
	ciphertext := enc[:len(enc)-10]

	// HKDF: iv(16) + cipherKey(32) + macKey(32) + refKey(32) = 112 bytes
	salt := make([]byte, 32) // zeros
	info := []byte("WhatsApp Audio Keys")

	h := hkdf.New(sha256.New, mediaKey, salt, info)
	expanded := make([]byte, 112)
	if _, err := io.ReadFull(h, expanded); err != nil {
		return nil, fmt.Errorf("hkdf: %w", err)
	}

	iv := expanded[0:16]
	cipherKey := expanded[16:48]
	macKey := expanded[48:80]

	// MAC = first 10 bytes of HMAC-SHA256(macKey, iv||ciphertext)
	m := hmac.New(sha256.New, macKey)
	m.Write(iv)
	m.Write(ciphertext)
	macFull := m.Sum(nil)
	if !hmac.Equal(macTrunc, macFull[:10]) {
		return nil, fmt.Errorf("invalid mac")
	}

	block, err := aes.NewCipher(cipherKey)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ciphertext not multiple of block size")
	}

	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)

	return pkcs7Unpad(plain)
}

func decryptAudioHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req Req
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if req.URL == "" || req.MediaKey == "" || req.FileSha256 == "" {
		http.Error(w, "missing url/mediaKey/fileSha256", http.StatusBadRequest)
		return
	}

	mediaKey, err := base64.StdEncoding.DecodeString(req.MediaKey)
	if err != nil {
		http.Error(w, "invalid mediaKey base64", http.StatusBadRequest)
		return
	}

	client := &http.Client{Timeout: 25 * time.Second}
	httpReq, _ := http.NewRequest("GET", req.URL, nil)
	httpReq.Header.Set("User-Agent", "wa-decrypt-service/1.0")

	resp, err := client.Do(httpReq)
	if err != nil {
		http.Error(w, "download failed", http.StatusBadRequest)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		http.Error(w, "download status not ok", http.StatusBadRequest)
		return
	}

	enc, err := io.ReadAll(resp.Body)
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}

	plain, err := decryptWA(enc, mediaKey)
	if err != nil {
		http.Error(w, "decrypt failed: "+err.Error(), http.StatusBadRequest)
		return
	}

	gotSha := sha256B64(plain)
	ok := gotSha == req.FileSha256

	out := Resp{
		MimeType: req.MimeType,
		Base64:   base64.StdEncoding.EncodeToString(plain),
		Sha256OK: ok,
		Sha256:   gotSha,
		Size:     len(plain),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func health(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(200)
	w.Write([]byte("ok"))
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", health)
	mux.HandleFunc("/decrypt-audio", decryptAudioHandler)

	srv := &http.Server{
		Addr:              ":3000",
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Println("listening on :3000")
	_ = srv.ListenAndServe()
}
