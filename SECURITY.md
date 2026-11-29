# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately through GitHub's [private vulnerability reporting](https://github.com/D0HY30N/mangwon/security/advisories/new) for this repository.

Include what you found, how to reproduce it, and the impact you expect. You will get an acknowledgement, and a fix or mitigation will be coordinated with you before details are made public.

Especially relevant are issues that could make mangwon:

- send active requests to anything outside `scope.yaml` (scope gate bypasses, DNS rebinding, redirects, proxies);
- expose the dashboard, its API or its token beyond the local user;
- let text controlled by a scanned host inject content into reports, the dashboard, the terminal or Burp.

## Supported versions

Fixes are made on the `main` branch and included in the next release.

## Responsible use

mangwon is meant for assets you own or are explicitly authorized to test. The `authorized: true` field in `scope.yaml` is a reminder, not a permission: obtaining written authorization is your responsibility.
