package nostr

import "core:strings"

// NIP-42 authentication and NIP-59 gift wrap visibility.

AUTH_KIND :: 22242
GIFT_WRAP_KIND :: 1059
EPHEMERAL_GIFT_WRAP_KIND :: 21059
// Allowed distance between an AUTH event's created_at and the relay clock.
AUTH_TIME_WINDOW :: 600

is_gift_wrap :: proc(kind: i64) -> bool {
	return kind == GIFT_WRAP_KIND || kind == EPHEMERAL_GIFT_WRAP_KIND
}

// Whether the filter could match a gift wrap.
filter_may_match_gift_wrap :: proc(f: Filter) -> bool {
	if !f.has_kinds {return true}
	for k in f.kinds {
		if is_gift_wrap(k) {return true}
	}
	return false
}

// Whether the filter explicitly asks for gift wraps.
filter_requests_gift_wrap :: proc(f: Filter) -> bool {
	return f.has_kinds && filter_may_match_gift_wrap(f)
}

// Whether `pubkey` is a recipient (`p` tag) of the event.
is_recipient :: proc(ev: Event, pubkey: string) -> bool {
	for tag in ev.tags {
		if len(tag) >= 2 && tag[0] == "p" && tag[1] == pubkey {return true}
	}
	return false
}

// Gift wraps are only visible to their recipients; everything else is
// visible to anyone.
visible_to :: proc(ev: Event, authed: []string) -> bool {
	if !is_gift_wrap(ev.kind) {return true}
	for pk in authed {
		if is_recipient(ev, pk) {return true}
	}
	return false
}

// The lowercase host name of a URL or Host header, without scheme, port,
// path or trailing dot.
url_host :: proc(s: string) -> string {
	h := strings.trim_space(s)
	if i := strings.index(h, "://"); i >= 0 {h = h[i + 3:]}
	if i := strings.index_any(h, "/?#"); i >= 0 {h = h[:i]}
	if i := strings.last_index_byte(h, '@'); i >= 0 {h = h[i + 1:]}
	if strings.has_prefix(h, "[") {
		// IPv6 literal
		if i := strings.index_byte(h, ']'); i >= 0 {h = h[:i + 1]}
	} else if i := strings.last_index_byte(h, ':'); i >= 0 {
		h = h[:i]
	}
	h = strings.trim_right(h, ".")
	return strings.to_lower(h, context.temp_allocator)
}

// Check a NIP-42 AUTH event against the connection's challenge and the
// relay's host name. The relay URL is compared loosely: only the host has
// to match, so ws/wss, ports and trailing slashes do not matter. The error
// message is suitable for an `OK` response.
validate_auth :: proc(ev: Event, challenge: string, host: string, now: i64) -> (err: string, ok: bool) {
	if ev.kind != AUTH_KIND {return "invalid: auth event must be kind 22242", false}
	if ev.created_at < now - AUTH_TIME_WINDOW || ev.created_at > now + AUTH_TIME_WINDOW {
		return "invalid: auth event created_at is out of range", false
	}
	challenge_ok, relay_ok := false, false
	expected := url_host(host)
	for tag in ev.tags {
		if len(tag) < 2 {continue}
		switch tag[0] {
		case "challenge":
			if challenge != "" && tag[1] == challenge {challenge_ok = true}
		case "relay":
			// Without a known host, any relay tag is accepted.
			if expected == "" || url_host(tag[1]) == expected {relay_ok = true}
		}
	}
	if !challenge_ok {return "invalid: challenge does not match", false}
	if !relay_ok {return "invalid: relay does not match", false}
	return validate(ev)
}
