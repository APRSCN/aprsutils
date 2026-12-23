package parser

// unsupportedFormats identifies payloads this parser does not decode.
// The caller decides whether a packet with such a payload may be forwarded.
var unsupportedFormats = map[string]string{
	"%":  "agrelo dfjr",
	"&":  "reserved",
	"(":  "unused",
	"+":  "reserved",
	"-":  "unused",
	".":  "reserved",
	"<":  "station capabilities",
	"[":  "maidenhead locator beacon",
	"\\": "unused",
	"]":  "unused",
	"^":  "unused",
}
