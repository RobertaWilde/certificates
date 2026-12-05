package api

import "strconv"

func parseUint64(raw string) (uint64, error) {
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, err
	}
	return value, nil
}

func itoaUint64(value uint64) string {
	return strconv.FormatUint(value, 10)
}

func itoaInt64(value int64) string {
	return strconv.FormatInt(value, 10)
}
