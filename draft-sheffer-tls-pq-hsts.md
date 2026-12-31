---
title: "An HSTS-like Header for Secure PQ Migration"
abbrev: "PQ-HSTS"
category: std

docname: draft-sheffer-tls-pq-hsts-latest
submissiontype: IETF
number:
date:
consensus: true
v: 3
area: "Security"
workgroup: "Transport Layer Security"
pi:
  comments: yes
keyword:
 - post-quantum migration
 - HSTS
 - Structured Fields
venue:
  group: "Transport Layer Security"
  type: "Working Group"
  mail: "tls@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/tls/"
  github: "yaronf/draft-sheffer-tls-pq-hsts"
  latest: "https://yaronf.github.io/draft-sheffer-tls-pq-hsts/draft-sheffer-tls-pq-hsts.html"

author:
 -
    ins: Y. Sheffer
    name: Yaron Sheffer
    organization: Independent
    email: yaronf.ietf@gmail.com
 -
    name: Tirumaleswar|Reddy.K
    organization: Nokia
    email: kondtir@gmail.com
 -
    ins: D. Benjamin
    name: David Benjamin
    organization: Google LLC
    email: davidben@google.com

informative:
  ChromiumPQAuthRoadmap:
    title: "Post-Quantum HTTPS Authentication Roadmap"
    target: https://www.chromium.org/Home/chromium-security/post-quantum-auth-roadmap/
    author:
      -
        ins: D. Benjamin
        name: David Benjamin
      -
        ins: J. DeBlasio
        name: Joe DeBlasio
    date: 2026-02
  ProtectingAgainstHSTSAbuse:
    title: Protecting Against HSTS Abuse
    target: https://webkit.org/blog/8146/protecting-against-hsts-abuse/
    author:
      -
        name: Brent Fulgham
    date: 2018-03-16
  StrictNavigationalSecurity:
    title: Strict Navigational Security
    target: https://github.com/mikewest/strict-navigation-security
    author:
      -
        name: Mike West
    date: 2019-09

...

--- abstract

This document defines an HTTP response header field, `Require-PQ-Auth`, that
instructs user agents to require authentication under a quantum-resistant
trust anchor in subsequent connections. This is a short-term, opt-in
mechanism for HTTP origins to protect against legacy classical trust
anchors. It will become unnecessary when UAs remove these trust anchors.


--- middle

# Introduction

Migrating TLS authentication to post-quantum cryptography cannot be done
by flipping a single switch. For a long period, many origins will still
present classical certificate chains, so user agents (UAs) will need to trust
classical trust anchors alongside quantum-resistant ones.
This allows an attacker able to forge classical certificates to downgrade the
connection. Whether or not the origin had actually upgraded, a client that
still accepts classical paths will treat that forged credential as valid.

This document defines an HTTP response header field, `Require-PQ-Auth`,
which allows an origin to indicate to the user agent to only accept chains
from quantum-resistant trust anchors in subsequent connections.

This is a near-term mechanism with several limitations described in
{{limitations}}. It is intended to be temporary, for use until classical trust
anchors are removed. {{ChromiumPQAuthRoadmap}} describes a
fuller migration program in which an HSTS-like opt-in is only an early
stage.

As additional context, deployments will use different quantum-resistant
credential forms, including Merkle Tree Certificates (MTC). Normative
requirements in this document stay at the trust-anchor abstraction so
those forms can satisfy `Require-PQ-Auth` without tying the pin to a
single encoding.

## Threat Model {#threat-model}

This document addresses classical trust-anchor impersonation during the
dual-trust-store migration period. An attacker forges a classical
certificate with a cryptographically-relevant quantum computer (CRQC)
for a name whose operator intends to use only quantum-resistant
authentication, and presents that credential to a dual-accepting UA. The
negotiated key agreement does not matter for this attack: the holder of
the forged credential can impersonate the server whether key agreement is
classical or quantum-resistant.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

The following terms are used in this document:

classical:
: Cryptography that is not designed to remain secure against a CRQC
  {{?RFC9958}}.

quantum-resistant:
: Cryptography that is designed to remain secure against a CRQC.

trust anchor:
: The root of acceptance for a certification path, as defined in {{!RFC5280}}.

Known PQ Host / PQ Policy:
: A host for which the UA stores a `Require-PQ-Auth` policy
  ({{syntax}}, {{ua-behavior}}), including expiry derived from `max-age`
  and whether `include-subdomains` applies. The UA obtains that policy by
  noting the header field or by local policy (for example, a
  preconfigured list).

# Syntax {#syntax}

`Require-PQ-Auth` is an HTTP Structured Header field {{!RFC9651}}. Its
value MUST be a Dictionary. Unknown members MUST be ignored.

If the field value cannot be parsed as a Dictionary or does not include a
valid `max-age` member, the UA MUST NOT
update any Noted PQ Policy for the host based on that field (any
previously Noted policy remains unchanged). See
{{Section 2.2 of !RFC9651}}.

The following Dictionary members are defined.

max-age:
: Integer (required). Non-negative number of seconds after receipt
  during which the UA regards the host as a Known PQ Host with this
  policy. A value of 0 signals the UA to delete any Noted PQ Policy for
  the host (including subdomain scope learned from this host).

include-subdomains:
: Boolean (optional). True if present as a bare Dictionary member. If
  set, the PQ Policy applies to the host and to hosts whose domain
  names are subdomains of that host's domain name, analogous to HSTS
  `includeSubDomains` {{?RFC6797}}.
  Absence means host-only scope.

Examples:

~~~
Require-PQ-Auth: max-age=86400
Require-PQ-Auth: max-age=31536000, include-subdomains
~~~

# Server Processing {#server}

If the server sends a `Require-PQ-Auth` header, all servers that are
authoritative for the origin MUST, for at least the period denoted by `max-age`,
serve a certification path that meets {{pq-checks}} in response to TLS
connections from post-quantum-capable UAs. If the `include-subdomains` member
is true, all servers authoritative for any subdomain of the origin MUST also
meet this requirement.

A typical server deployment will need a combination of classical and
post-quantum certification paths for all its supported UAs, including legacy
ones that do not support quantum-resistant trust anchors. This header does not
constrain connections from legacy UAs. Servers MAY continue to serve classical
certification paths in those cases.

How legacy and post-quantum-capable UAs are determined is out of scope for this
document. {{Section 4.5.1.2 of !RFC9846}} describes the general framework for
TLS certificate selection, but the exact criteria can be application-dependent,
depending on the ClientHello fields sent by each UA, the trust anchors each UA
trusts, etc.

The server MUST send `Require-PQ-Auth` only over HTTPS. If sent, it SHOULD
include the header on every HTTPS response.

## Choosing Policy Parameters

`max-age` SHOULD reflect how long the operator is willing to keep the
commitment above. Operators typically start with a short `max-age` while
gaining confidence, then increase it.

`include-subdomains` MUST NOT be sent unless every host that would be
covered can likewise satisfy the commitment for the same window.

## Updating and Clearing Policy

A valid `Require-PQ-Auth` field replaces any previously Noted PQ Policy
for that host when the UA notes it ({{ua-behavior}}). Omitting the header
does not clear Noted policy.

To delete client state before expiry, the server sends `max-age` with
value 0. UAs that successfully note that response MUST delete the Noted
PQ Policy ({{ua-behavior}}). However, this mechanism is limited. UAs with
the previous Noted policy will continue to enforce the policy until it is
cleared. A server that is no longer able to meet the commitment might be
unable to serve such UAs until the outstanding policies expire.

# User Agent Behavior {#ua-behavior}

This section defines how UAs note and enforce `Require-PQ-Auth` policy.

## Noting the Header {#noting}

Upon receipt of a valid `Require-PQ-Auth` header field in an HTTP response, the
UA notes a PQ Policy when all of the following hold, and MUST NOT note
one otherwise:

1. The response was received over an error-free HTTPS connection that
   uses TLS 1.3 {{!RFC9846}} or later.
2. That connection meets the checks in {{pq-checks}}.

When noting, the UA MUST:

1. Store a PQ Policy for the host as a Known PQ Host, with expiry derived
   from `max-age` (or delete the policy if `max-age` is 0).
2. Store the value of the `include-subdomains` member.

If a subsequent valid `Require-PQ-Auth` field is noted for the host, it
replaces the prior PQ Policy (including the `include-subdomains` member) for
that host. Absence of the header field on a later response does not by itself
clear PQ Policy before expiry; servers clear state with `max-age` of 0.

Although this mechanism is similar to HSTS {{?RFC6797}}, Known PQ Hosts are
separate from Known HSTS Hosts, with separate values for `max-age` and
`include-subdomains`.

UAs MAY additionally configure other hosts as Known PQ Hosts via local policy.
For example, the UA MAY be pre-configured with a list of pre-loaded Known PQ
Hosts, similar to {{Section 12.3 of ?RFC6797}}.

## Quantum-Resistant Trust Anchors {#pq-checks}

A connection meets the checks of this section when both of the following
hold. These checks apply when noting a PQ Policy and when enforcing one.

1. The trust anchor that caused acceptance is quantum-resistant.
2. The `SignatureScheme` in the server's CertificateVerify message
   ({{Section 4.5.2 of !RFC9846}}) is quantum-resistant, or equivalently
   the end-entity public key is quantum-resistant.

Which trust anchors and algorithms count as quantum-resistant is a matter of
local policy. The UA is presumed to maintain classical trust anchors alongside
quantum-resistant ones during the dual-trust-store period. This document
states the property, not a closed algorithm list.

## Enforcement {#enforcement}

When a UA establishes a connection to a host, it checks if either:

* the host is a Known PQ Host
* the host is a subdomain of a Known PQ Host with `include-subdomains`

If either of these conditions hold, the connection MUST use TLS 1.3 {{!RFC9846}}
or later, and MUST meet the checks in {{pq-checks}}.

If the connection does not meet those requirements, the UA MUST abort the
TLS handshake with a fatal "handshake_failure" alert ({{!RFC9846}},
Section 6.2).

The UA MAY skip enforcement according to local policy. For example,
similar to {{Section 2.6 of ?RFC7469}}, the UA MAY skip enforcement if
the validated certificate chain terminates at a user-defined trust
anchor, rather than a trust anchor built into the UA (or underlying
platform). The main use case is a middlebox that terminates TLS using
such a locally installed trust anchor.

Once the UA has removed classical trust anchors, `Require-PQ-Auth` is redundant.
Such UAs MAY remove support for this mechanism and stop tracking Known PQ Hosts.
Once all supported UAs are at this stage, servers MAY stop sending this header.


# Operational Considerations {#ops}

The commitment in {{server}} applies to every authoritative server for
each covered name. Operators that use multiple CDNs, failover providers,
or HTTP/3 endpoints advertised via Alt-Svc {{?RFC7838}} need each of them
to meet {{pq-checks}} toward UAs that enforce this mechanism, for the full
`max-age` window.

`Require-PQ-Auth` policy is independent of HSTS policy. Operators choose
`max-age` and `include-subdomains` for this header separately from
`Strict-Transport-Security`. Noting requires HTTPS ({{noting}}); the host
need not be a Known HSTS Host.

Enterprises that operate private CAs can migrate host by host by installing
those CAs under local policy that
constrains trust to listed domain names (a per-domain CA preload). Some
browsers already support such constrained trust-anchor configuration.
Connections that terminate at a user-defined trust anchor are outside
this mechanism when the UA skips enforcement per {{enforcement}}.

# Security Considerations

The security considerations of HSTS ({{Section 14 of ?RFC6797}}) apply
to `Require-PQ-Auth`. This section covers where they differ.

## CertificateVerify Check and Opt-Out Credentials {#security-path}

This mechanism targets trust-anchor migration, but a trust-anchor-only
check would not suffice. Quantum-resistant CAs may still issue classical
end-entity credentials as a transitional opt-out. Such a credential may
be issued on its own, or embedded in a classical outer certificate
{{?I-D.davidben-lamps-turducken-certs}}. Sent with
`Require-PQ-Auth`, such a credential would leave the connection exposed to
a CRQC attacking the classical leaf key. The second check in {{pq-checks}}
rejects that misconfiguration.

## Key Agreement {#security-ke}

Quantum resistance for a TLS session also requires a quantum-resistant
key agreement mechanism. While `Require-PQ-Auth` does not directly
constrain the key agreement, the TLS handshake provides downgrade
protection when the authentication itself is secure
({{Appendix F.1 of !RFC9846}}). Provided the Known PQ Host's TLS server
is correctly configured to prefer quantum-resistant key agreement
methods, a CRQC cannot downgrade the TLS session to a classical key
agreement mechanism.

The authentication pin still mitigates the threat this document
targets even if key agreement remains classical. Classical trust-anchor
impersonation requires offline certificate forgery with a CRQC. Breaking a live classical Diffie-Hellman
key agreement to recover session keys requires a real-time
CRQC attack on that handshake. That is a harder, later capability than
the dual-trust-store impersonation this pin blocks for Known PQ Hosts.

## Non-Conformant User Agent Implications

UAs that do not implement this document ignore the header field. If
such a UA accepts both classical and quantum-resistant authentication, an
attacker with a CRQC can present a forged classical certificate even when
the server offers a quantum-resistant one.

## Limitations

As with HSTS, noting a PQ Policy does not protect initial visits to an origin.
An attacker who can modify that first response can strip `Require-PQ-Auth`,
and the UA never notes the policy. Additionally, UAs might limit state set by
an origin, as described in {{privacy}}. When state is limited, there are more
"initial" responses for an attacker to intercept.

{{noting}} permits UAs to configure other Known PQ Hosts as local policy,
such as a pre-configured list. While such measures can mitigate this attack,
they can introduce other limitations when the number of otherwise
quantum-resistant hosts exceeds an implementation's size limits.

Non-browser clients may be further limited in their ability to both maintain
state and include large, pre-configured lists.

These limitations mean `Require-PQ-Auth` is only viable as a temporary measure
for a limited number of applications. In many applications, it will still be
necessary to keep trusting classical trust anchors in the near term.
{{ChromiumPQAuthRoadmap}}
describes one such transition plan.

## Denial of Service

An attacker that controls a middlebox that terminates TLS can cause a UA
to note `Require-PQ-Auth` only when the connection meets {{pq-checks}}. A
middlebox that cannot meet those checks cannot set the policy.

If the attacker can meet the checks and sets a large `max-age`, UAs that
note the policy require {{pq-checks}} until the policy expires.
`include-subdomains` extends that requirement to every covered name.
Sending `max-age` of 0 does not remove the policy unless some endpoint
the UA will accept can still meet {{pq-checks}} and deliver that value
({{server}}). If the attacker was the only such endpoint and then stops
meeting the checks, the origin stays unreachable until the policy
expires.

# Privacy Considerations {#privacy}

The mechanism described in {{noting}} causes a UA to maintain state based on
user activity in the UA. This state could be used to correlate user activity
across contexts, such as across sites or between normal and private browsing
profiles. {{ProtectingAgainstHSTSAbuse}} and {{StrictNavigationalSecurity}}
discuss analogous issues for HSTS.

UAs SHOULD mitigate this by clearing Known PQ Hosts when the user clears other
site-specific state, and by partitioning Known PQ Host state across sensitive
contexts, such as across sites or across browsing profiles. Note that these
mitigations will limit the effectiveness of this mechanism, as discussed in
{{limitations}}.

# IANA Considerations

IANA is requested to register the following entry in the "Hypertext
Transfer Protocol (HTTP) Field Name Registry" defined in
{{Section 16.3.1 of !RFC9110}}. The registration is:

Field name:
: `Require-PQ-Auth`

Status:
: permanent

Structured Type:
: Dictionary

Specification document(s):
: this document; see {{syntax}}

Comments:
: Defined for the header section of HTTP responses. Not defined for
  use as a trailer field.


--- back

# Document History

RFC Editor: please remove before publication.

## draft-sheffer-tls-pq-hsts-01

- {{pq-checks}}: quantum-resistant trust anchor plus CertificateVerify
  `SignatureScheme` or equivalently end-entity public key; note
  enterprise per-domain CA preload ({{ops}}, {{enforcement}}).
- {{security-path}}: cite
  {{?I-D.davidben-lamps-turducken-certs}} for embedding of a
  transitional opt-out credential.

## draft-sheffer-tls-pq-hsts-00

Initial version.

# Acknowledgments
{:numbered="false"}

{{?I-D.sheffer-tls-pqc-continuity}} defines a similar opt-in mechanism, but at
the TLS layer, instead of the HTTP layer. This document adapts those ideas for
the HTTP layer.
