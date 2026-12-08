# Shortcuts. Every target is a plain script or terraform command you can run by hand.
TF := terraform -chdir=terraform
export AWS_REGION := us-east-1

.PHONY: preflight test init plan apply harden scan-before scan-after attacks detections linux-before linux-harden linux-after release teardown

preflight:      ## account safety checks (MFA, non-root, budget)
	./scripts/preflight.sh
test:           ## offline unit tests for the remediation Lambdas
	python3 -m pytest -q tests
init:
	$(TF) init
plan:
	$(TF) plan
apply:          ## deploy the WEAK baseline
	$(TF) apply -var posture=weak
harden:         ## re-deploy with fixes applied
	$(TF) apply -var posture=hardened
scan-before:
	./scripts/prowler-scan.sh before
scan-after:
	./scripts/prowler-scan.sh after
attacks:
	./scripts/run-attack.sh all
detections:
	./scripts/check-detections.sh
linux-before:
	./scripts/linux/run-on-host.sh scripts/linux/lynis-audit.sh
linux-harden:
	./scripts/linux/run-on-host.sh scripts/linux/harden.sh
linux-after:
	./scripts/linux/run-on-host.sh scripts/linux/lynis-audit.sh
release:        ## undo quarantines so Stratus can clean up
	./scripts/release-quarantine.sh
teardown:       ## destroy everything and verify
	./scripts/teardown.sh
