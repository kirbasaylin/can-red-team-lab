.PHONY: setup cpp test emulator capture discover spoof monitor clean

setup:
	python -m pip install -r requirements.txt

cpp:
	$(MAKE) -C cpp

# The following run against whichever backend CANLAB_INTERFACE selects
# (virtual by default; socketcan/vcan0 after scripts/setup_vcan.sh).
emulator:
	python ecu/ecu_emulator.py

capture:
	python tools/capture.py --seconds 5 --out capture.log

discover:
	python tools/arbid_discovery.py --seconds 3

spoof:
	python attacks/spoof_attack.py --speed 240 --seconds 2

monitor:
	python defense/monitor.py --seconds 5

test:
	python -m pytest -q tests/

clean:
	rm -f capture.log cpp/can_send
	find . -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
