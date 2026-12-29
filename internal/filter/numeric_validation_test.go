package filter

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func testLuhnNumber(prefix string, length int) string {
	body := prefix + strings.Repeat("0", length-len(prefix)-1)
	for check := byte('0'); check <= '9'; check++ {
		if num := body + string(check); luhnValid(num) {
			return num
		}
	}
	panic("missing Luhn digit")
}

func testIDNumber(body string) string {
	weights := [...]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	sum := 0
	for i, weight := range weights {
		sum += int(body[i]-'0') * weight
	}
	return body + string("10X98765432"[sum%11])
}

func TestCardIssuerLengthsAndGroupedForms(t *testing.T) {
	f := newFilter(t)
	// Published test PANs only; never actual account data.
	cards := []string{"4111111111111111", "4012888888881881", "4222222222222", "5555555555554444",
		"2223003122003222", "378282246310005", "6011111111111117", "3530111333300000", "30569309025904", "6200000000000005"}
	for _, card := range cards {
		for _, separator := range []string{"", " ", "-"} {
			var groups []string
			for i := 0; i < len(card); i += 4 {
				groups = append(groups, card[i:min(i+4, len(card))])
			}
			input := strings.Join(groups, separator)
			if result := f.Redact(input); !result.Hit || result.Redacted != "[BANK_CARD]" {
				t.Fatalf("test PAN form did not redact as a complete card (length %d, separator %q)", len(card), separator)
			}
		}
	}
	for _, card := range []string{"378282246310005", "30569309025904"} {
		for _, separator := range []string{" ", "-"} {
			input := strings.Join([]string{card[:4], card[4:10], card[10:]}, separator)
			if result := f.Redact(input); !result.Hit || result.Redacted != "[BANK_CARD]" {
				t.Errorf("4-6-%d form with separator %q not fully redacted", len(card)-10, separator)
			}
		}
	}
	for _, tc := range []struct {
		prefix string
		length int
		valid  bool
	}{
		{"4", 13, true}, {"4", 16, true}, {"4", 19, true}, {"4", 15, false},
		{"51", 16, true}, {"55", 16, true}, {"50", 16, false}, {"56", 16, false},
		{"2221", 16, true}, {"2720", 16, true}, {"2220", 16, false}, {"2721", 16, false},
		{"34", 15, true}, {"37", 15, true}, {"34", 16, false},
		{"6011", 16, true}, {"644", 17, true}, {"649", 18, true}, {"65", 19, true}, {"643", 16, false},
		{"3528", 16, true}, {"3589", 19, true}, {"3527", 16, false}, {"3590", 16, false},
		{"62", 16, true}, {"62", 19, true}, {"62", 15, false},
		{"300", 14, true}, {"305", 19, true}, {"36", 14, true}, {"38", 18, true}, {"39", 19, true}, {"306", 14, false},
		{"1500", 13, false}, {"1999", 19, false}, {"6759", 16, false},
	} {
		num := testLuhnNumber(tc.prefix, tc.length)
		if got := bankCardValid(num); got != tc.valid {
			t.Errorf("issuer=%s length=%d valid=%v want=%v", tc.prefix, tc.length, got, tc.valid)
		}
		if tc.valid {
			bad := num[:len(num)-1] + string('0'+(num[len(num)-1]-'0'+1)%10)
			if bankCardValid(bad) {
				t.Error("invalid Luhn accepted")
			}
		}
	}
	if bankCardValid("4x11111111111111") || bankCardValid("") {
		t.Fatal("non-numeric card accepted")
	}
}

func TestRejectNonCardGroupingEvenWithValidIssuerAndLuhn(t *testing.T) {
	f := newFilter(t)
	visa := testLuhnNumber("409612131124", 13)
	unionPay := testLuhnNumber("620012131124123", 16)
	diners15 := testLuhnNumber("3056", 15)
	for name, text := range map[string]string{
		"visa columns":     "4096 12 13 11 24 " + visa[12:],
		"unionpay columns": "6200 12 13 11 24 " + unionPay[12:],
		"mixed":            "4111-1111 1111-1111",
		"mixed Amex":       "3782-822463 10005",
		"mixed Diners":     "3056 930902-5904",
		"Diners as Amex":   diners15[:4] + "-" + diners15[4:10] + "-" + diners15[10:],
	} {
		t.Run(name, func(t *testing.T) {
			if !bankCardValid(digitsOf(text)) {
				t.Fatal("invalid test number")
			}
			if result := f.Redact(text); result.Hit || result.Redacted != text {
				t.Fatal("non-card grouping redacted")
			}
		})
	}
	if got := f.Redact("Phone " + "[PHONE]").Redacted; got != "Phone [PHONE]" {
		t.Error("international phone example no longer detected")
	}
}

func TestChineseIDValidation(t *testing.T) {
	today := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"11000020000229001", true}, {"65000019000101001", true}, {"82000020261213001", true},
		{"11000019000229001", false}, {"11000020010229001", false}, {"11000020000431001", false},
		{"11000020001301001", false}, {"11000018991231001", false}, {"11000020261214001", false},
		{"99000020000101001", false}, {"10000020000101001", false},
	} {
		num := testIDNumber(tc.body)
		if idCardValid(num, today) != tc.want || idCardValid(strings.ToLower(num), today) != tc.want {
			t.Errorf("synthetic ID validation failed for birth=%s province=%s", tc.body[6:14], tc.body[:2])
		}
		if tc.want {
			bad := num[:17] + "!"
			if idCardValid(bad, today) {
				t.Error("invalid check character accepted")
			}
			result := newFilter(t).Redact(num)
			if !result.Hit || result.Redacted != "[ID]" {
				t.Error("valid synthetic ID not detected")
			}
		}
	}
}

func TestNumericFalsePositiveSample(t *testing.T) {
	rng := rand.New(rand.NewSource(8086))
	today := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	const samples = 10000
	counts := map[string]int{}
	f := newFilter(t)
	for i := 0; i < samples; i++ {
		values := map[string]string{
			"timestamp13": fmt.Sprint(1500000000000 + rng.Int63n(500000000000)),
			"timestamp16": fmt.Sprint(1500000000000000 + rng.Int63n(500000000000000)),
			"numeric18":   fmt.Sprint(100000000000000000 + rng.Int63n(900000000000000000)),
			"snowflake19": fmt.Sprint(1000000000000000000 + rng.Int63n(1000000000000000000)),
		}
		for kind, value := range values {
			redacted := f.Redact(value)
			if kind != "numeric18" && redacted.Hit {
				t.Fatalf("unexpected %s full-filter hit", kind)
			}
			if kind == "numeric18" {
				for _, entity := range redacted.Entities {
					if entity.Type == "id" {
						counts["numeric18/id_full_filter"]++
					}
				}
			}
			for _, span := range detectPII(value) {
				counts[kind+"/"+span.entityType]++
				if kind != "numeric18" || span.entityType != "bank_card" && span.entityType != "id" {
					t.Fatalf("unexpected %s numeric false positive from %s", kind, span.entityType)
				}
			}
		}
		// The ID rule's false-positive rate is separate from valid card IIN
		// collisions in random 18-digit data.
		if idCardValid(values["numeric18"], today) {
			counts["numeric18/id_valid"]++
		}
	}
	if counts["numeric18/id_full_filter"] != 0 {
		t.Fatalf("random 18-digit ID false positives: %d/%d", counts["numeric18/id_full_filter"], samples)
	}
	t.Logf("seed=8086 samples_per_shape=%d hits=%v", samples, counts)
}
