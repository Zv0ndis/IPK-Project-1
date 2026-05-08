.PHONY: all build clean test test-tcp test-udp NixDevShellName

all: build

NixDevShellName:
	@echo "go"

build:
	cd src && go build -o ../ipk-L4-scan .
	chmod +x ipk-L4-scan

clean:
	rm -f ipk-L4-scan

test:
	cd src && go test -c -o ../testbin
	sudo ./testbin -test.v | awk '/^=== RUN/ { \
total++; \
if ($$0 ~ /TCP/ || $$0 ~ /[Tt]cp/) tcp_total++; \
if ($$0 ~ /UDP/ || $$0 ~ /[Uu]dp/) udp_total++; \
} \
/^--- PASS:/ { \
pass++; \
if ($$0 ~ /TCP/ || $$0 ~ /[Tt]cp/) tcp_pass++; \
if ($$0 ~ /UDP/ || $$0 ~ /[Uu]dp/) udp_pass++; \
} \
/^--- FAIL:/ { \
fail++; \
if ($$0 ~ /TCP/ || $$0 ~ /[Tt]cp/) tcp_fail++; \
if ($$0 ~ /UDP/ || $$0 ~ /[Uu]dp/) udp_fail++; \
} \
{print} \
END { \
print "\n==========================="; \
print "Tests Total: " total+0; \
print "Tests Passed: " pass+0; \
print "Tests Failed: " fail+0; \
print "---------------------------"; \
print "TCP Tests: " tcp_total+0 " (" tcp_pass+0 " passed, " tcp_fail+0 " failed)"; \
print "UDP Tests: " udp_total+0 " (" udp_pass+0 " passed, " udp_fail+0 " failed)"; \
print "==========================="; \
}' || true
	rm -f testbin

test-tcp:
	go test -c -o testbintcp
	sudo ./testbintcp -test.v -test.run TCP | awk '/^=== RUN/ {total++} /^--- PASS:/ {pass++} /^--- FAIL:/ {fail++} {print} END { print "\n===========================\nTCP Tests Total: " total+0 "\nTCP Tests Passed: " pass+0 "\nTCP Tests Failed: " fail+0 "\n===========================" }' || true
	rm -f testbintcp

test-udp:
	go test -c -o testbinudp
	sudo ./testbinudp -test.v -test.run UDP | awk '/^=== RUN/ {total++} /^--- PASS:/ {pass++} /^--- FAIL:/ {fail++} {print} END { print "\n===========================\nUDP Tests Total: " total+0 "\nUDP Tests Passed: " pass+0 "\nUDP Tests Failed: " fail+0 "\n===========================" }' || true
	rm -f testbinudp
