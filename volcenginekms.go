// SPDX-License-Identifier: MPL-2.0

package volcenginekms

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
	"github.com/volcengine/volcengine-go-sdk/service/kms"
	"github.com/volcengine/volcengine-go-sdk/volcengine"
	"github.com/volcengine/volcengine-go-sdk/volcengine/credentials"
	"github.com/volcengine/volcengine-go-sdk/volcengine/session"
)

const Type wrapping.WrapperType = "volcenginekms"

type wrapperState struct {
	client *kms.KMS
	keyID  string
}

type Wrapper struct {
	state atomic.Pointer[wrapperState]
}

var _ wrapping.Wrapper = (*Wrapper)(nil)

func NewWrapper() *Wrapper {
	return &Wrapper{}
}

func (w *Wrapper) Type(context.Context) (wrapping.WrapperType, error) {
	return Type, nil
}

func (w *Wrapper) KeyId(context.Context) (string, error) {
	if state := w.state.Load(); state != nil {
		return state.keyID, nil
	}
	return "", nil
}

func (w *Wrapper) SetConfig(ctx context.Context, opt ...wrapping.Option) (*wrapping.WrapperConfig, error) {
	cfg, err := parseConfig(opt...)
	if err != nil {
		return nil, err
	}
	sess, err := session.NewSession(volcengine.NewConfig().
		WithRegion(cfg.region).
		WithHTTPClient(&http.Client{Timeout: 20 * time.Second}).
		WithCredentials(credentials.NewEcsRoleCredentials(cfg.ecsRoleName)))
	if err != nil {
		return nil, fmt.Errorf("initialize Volcengine KMS session: %w", err)
	}
	client := kms.New(sess)

	output, err := client.DescribeKeyWithContext(ctx, &kms.DescribeKeyInput{
		KeyID: volcengine.String(cfg.keyID),
	})
	if err != nil {
		return nil, fmt.Errorf("Volcengine KMS DescribeKey: %w", err)
	}
	if output == nil || output.Key == nil || volcengine.StringValue(output.Key.ID) == "" {
		return nil, errors.New("Volcengine KMS DescribeKey returned no key ID")
	}

	w.state.Store(&wrapperState{client: client, keyID: *output.Key.ID})
	return &wrapping.WrapperConfig{Metadata: map[string]string{
		"region":     cfg.region,
		"kms_key_id": *output.Key.ID,
	}}, nil
}

func (w *Wrapper) Encrypt(ctx context.Context, plaintext []byte, opt ...wrapping.Option) (*wrapping.BlobInfo, error) {
	state := w.state.Load()
	if state == nil {
		return nil, errors.New("volcengine kms wrapper is not configured")
	}
	if plaintext == nil {
		return nil, errors.New("plaintext is nil")
	}
	envelope, err := wrapping.EnvelopeEncrypt(plaintext, opt...)
	if err != nil {
		return nil, fmt.Errorf("encrypt envelope: %w", err)
	}
	defer clear(envelope.Key)

	output, err := state.client.EncryptWithContext(ctx, &kms.EncryptInput{
		KeyID:     volcengine.String(state.keyID),
		Plaintext: volcengine.String(base64.StdEncoding.EncodeToString(envelope.Key)),
	})
	if err != nil {
		return nil, fmt.Errorf("Volcengine KMS Encrypt: %w", err)
	}
	if output == nil || volcengine.StringValue(output.CiphertextBlob) == "" {
		return nil, errors.New("Volcengine KMS Encrypt returned no wrapped key")
	}

	return &wrapping.BlobInfo{
		Ciphertext: envelope.Ciphertext,
		Iv:         envelope.Iv,
		KeyInfo: &wrapping.KeyInfo{
			KeyId:      state.keyID,
			WrappedKey: []byte(*output.CiphertextBlob),
		},
	}, nil
}

func (w *Wrapper) Decrypt(ctx context.Context, blob *wrapping.BlobInfo, opt ...wrapping.Option) ([]byte, error) {
	state := w.state.Load()
	if state == nil {
		return nil, errors.New("volcengine kms wrapper is not configured")
	}
	if blob == nil || blob.KeyInfo == nil || len(blob.KeyInfo.WrappedKey) == 0 {
		return nil, errors.New("ciphertext is missing the wrapped key")
	}

	// Volcengine KMS resolves the original key from CiphertextBlob.
	output, err := state.client.DecryptWithContext(ctx, &kms.DecryptInput{
		CiphertextBlob: volcengine.String(string(blob.KeyInfo.WrappedKey)),
	})
	if err != nil {
		return nil, fmt.Errorf("Volcengine KMS Decrypt: %w", err)
	}
	if output == nil || volcengine.StringValue(output.Plaintext) == "" {
		return nil, errors.New("Volcengine KMS Decrypt returned no data key")
	}

	key, err := base64.StdEncoding.DecodeString(*output.Plaintext)
	defer clear(key)
	if err != nil {
		return nil, fmt.Errorf("decode Volcengine KMS data key: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("Volcengine KMS Decrypt returned an invalid data key length")
	}

	plaintext, err := wrapping.EnvelopeDecrypt(&wrapping.EnvelopeInfo{
		Ciphertext: blob.Ciphertext,
		Iv:         blob.Iv[:len(blob.Iv):len(blob.Iv)],
		Key:        key,
	}, opt...)
	if err != nil {
		return nil, fmt.Errorf("decrypt envelope: %w", err)
	}
	return plaintext, nil
}
