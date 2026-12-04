// SPDX-License-Identifier: MPL-2.0

package volcenginekms

import (
	"errors"
	"os"
	"strings"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
)

const defaultRegion = "cn-beijing"

type config struct {
	region      string
	keyID       string
	ecsRoleName string
}

func parseConfig(opt ...wrapping.Option) (config, error) {
	opts, err := wrapping.GetOpts(opt...)
	if err != nil {
		return config{}, err
	}

	values := opts.WithConfigMap
	cfg := config{
		region:      strings.TrimSpace(values["region"]),
		keyID:       strings.TrimSpace(opts.WithKeyId),
		ecsRoleName: strings.TrimSpace(values["ecs_role_name"]),
	}
	if cfg.keyID == "" {
		cfg.keyID = strings.TrimSpace(values["key_id"])
	}
	if cfg.keyID == "" {
		cfg.keyID = strings.TrimSpace(values["kms_key_id"])
	}
	if !opts.WithDisallowEnvVars {
		if v := strings.TrimSpace(os.Getenv("VOLCENGINEKMS_WRAPPER_KEY_ID")); v != "" {
			cfg.keyID = v
		}
		if v := strings.TrimSpace(os.Getenv("VOLCENGINE_REGION")); v != "" {
			cfg.region = v
		}
	}
	if cfg.region == "" {
		cfg.region = defaultRegion
	}
	if cfg.keyID == "" {
		return config{}, errors.New("volcengine kms: key_id is required")
	}
	return cfg, nil
}
