package service

import (
	"errors"
	"math"
	"math/big"
	"regexp"
	"strings"
)

var trafficLimitInputRegexp = regexp.MustCompile(`(?i)^\s*([0-9]+(?:\.[0-9]+)?)\s*([kmgt]?b?|[kmgt])\s*$`)

// NormalizeTrafficLimitType 归一化流量限额计算类型。
// 支持: total | max | min | up | down（兼容中英文别名）
func NormalizeTrafficLimitType(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	switch s {
	case "", "total", "sum", "all", "总和":
		return "total"
	case "max", "最大":
		return "max"
	case "min", "最小":
		return "min"
	case "up", "upload", "上传":
		return "up"
	case "down", "download", "下载":
		return "down"
	default:
		return "total"
	}
}

func TrafficLimitTypeCN(v string) string {
	switch NormalizeTrafficLimitType(v) {
	case "max":
		return "最大"
	case "min":
		return "最小"
	case "up":
		return "上传"
	case "down":
		return "下载"
	default:
		return "总和"
	}
}

// ComputeTrafficUsedByLimitType 根据限额类型计算已用流量。
func ComputeTrafficUsedByLimitType(up, down int64, limitType string) int64 {
	t := NormalizeTrafficLimitType(limitType)
	switch t {
	case "max":
		if up > down {
			return up
		}
		return down
	case "min":
		if up < down {
			return up
		}
		return down
	case "up":
		return up
	case "down":
		return down
	default:
		if down > 0 && up > math.MaxInt64-down {
			return math.MaxInt64
		}
		return up + down
	}
}

// ResolveTrafficLimit accepts an explicit byte count or a decimal with a unit.
// Invalid user input must never silently remove an existing quota.
func ResolveTrafficLimit(raw string, fallback int64) (int64, error) {
	invalid := errors.New("流量限额无效，请填写带单位的非负数（如 500 GB），0 B 表示不限量")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if fallback < 0 {
			return 0, invalid
		}
		return fallback, nil
	}
	if len(raw) > 96 {
		return 0, invalid
	}
	m := trafficLimitInputRegexp.FindStringSubmatch(raw)
	if len(m) != 3 {
		return 0, invalid
	}
	n, ok := new(big.Rat).SetString(m[1])
	if !ok {
		return 0, invalid
	}
	if n.Sign() == 0 {
		return 0, nil
	}
	var scale int64
	switch strings.ToUpper(m[2]) {
	case "B":
		scale = 1
	case "K", "KB":
		scale = 1 << 10
	case "M", "MB":
		scale = 1 << 20
	case "G", "GB":
		scale = 1 << 30
	case "T", "TB":
		scale = 1 << 40
	default:
		return 0, invalid
	}
	n.Mul(n, big.NewRat(scale, 1))
	bytes := new(big.Int).Quo(n.Num(), n.Denom())
	if !bytes.IsInt64() || bytes.Sign() <= 0 {
		return 0, invalid
	}
	return bytes.Int64(), nil
}

func ParseTrafficLimitInputToBytes(raw string) int64 {
	n, _ := ResolveTrafficLimit(raw, 0)
	return n
}

// NormalizeTrafficThresholdPercent 归一化阈值百分比到 0-100。
// 0 表示不限制。
func NormalizeTrafficThresholdPercent(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
