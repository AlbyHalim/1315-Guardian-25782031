import csv
import yaml
import time
import re
import os
import subprocess
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException


BASE_DIR = "/home"


with open(os.path.join(BASE_DIR, "desired_state.yaml")) as f:
    desired = yaml.safe_load(f)

with open(os.path.join(BASE_DIR, "inventory.yaml")) as f:
    inventory = yaml.safe_load(f)


XYZ = desired["npm_xyz"]
SYSLOG = desired["syslog_server"]
POLL = desired["guardian"]["poll_interval"]
MAX_HEAL = desired["guardian"]["max_heal_attempts"]


CSV_FILE = os.path.join(BASE_DIR, f"monitoring_log_{XYZ}.csv")
REPORT_FILE = os.path.join(BASE_DIR, f"incident_report_{XYZ}.md")

USERNAME = inventory["all"]["vars"]["ansible_user"]
PASSWORD = inventory["all"]["vars"]["ansible_password"]
ENABLE_PASSWORD = inventory["all"]["vars"]["ansible_become_password"]


DEVICES = {}


for group in ("routers", "switches"):
    for name, data in inventory["all"]["children"][group]["hosts"].items():
        DEVICES[name] = {
            "device_type": "cisco_ios",
            "host": data["ansible_host"],
            "username": USERNAME,
            "password": PASSWORD,
            "secret": ENABLE_PASSWORD,
            "timeout": 10,
            "conn_timeout": 10,
        }


def init_csv():
    if not os.path.exists(CSV_FILE):
        with open(CSV_FILE, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp", "cycle", "device", "code",
                "item", "expected", "actual", "status", "action"
            ])


def record(cycle, device, code, item, expected, actual, status, action="NONE"):
    with open(CSV_FILE, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            datetime.now().isoformat(timespec="seconds"),
            cycle, device, code, item,
            expected, actual, status, action
        ])


def get_config(connection):
    return connection.send_command("show running-config", read_timeout=30)


def check_device(name, cycle):
    results = []
    connection = None


    try:
        connection = ConnectHandler(**DEVICES[name])
        connection.enable()
        config = get_config(connection)


        expected_hostname = f"{name}-{XYZ}"
        hostname_match = re.search(r"(?m)^hostname\s+(\S+)", config)
        actual_hostname = hostname_match.group(1) if hostname_match else "NOT FOUND"


        results.append((
            "GS-01", "hostname", expected_hostname,
            actual_hostname,
            "OK" if actual_hostname == expected_hostname else "DRIFT"
        ))


        syslog_match = re.search(
            r"(?m)^logging host\s+(\S+)", config
        )

        actual_syslog = syslog_match.group(1) if syslog_match else "NOT FOUND"


        results.append((
            "GS-02", "syslog", SYSLOG,
            actual_syslog,
            "OK" if actual_syslog == SYSLOG else "DRIFT"
        ))


        if name == "R1":
            section = re.search(
                r"(?ms)^interface Loopback31\s*\n(.*?)(?=^interface |\Z)",
                config
            )

            loop_config = section.group(1) if section else ""


            ip_ok = bool(re.search(
                r"(?m)^\s*ip address 10\.31\.31\.1 255\.255\.255\.255$",
                loop_config
            ))

            desc_ok = bool(re.search(
                r"(?m)^\s*description PROTECTED_BY_GUARDIAN_031$",
                loop_config
            ))

            shutdown = bool(re.search(
                r"(?m)^\s*shutdown\s*$", loop_config
            ))


            actual = (
                f"ip={'OK' if ip_ok else 'WRONG'}, "
                f"description={'OK' if desc_ok else 'WRONG'}, "
                f"shutdown={'YES' if shutdown else 'NO'}, "
                f"present={'YES' if section else 'NO'}"
            )

            good = ip_ok and desc_ok and not shutdown and bool(section)


            results.append((
                "GS-03", "Loopback31", 
                "10.31.31.1/32; PROTECTED_BY_GUARDIAN_031; UP",
                actual, "OK" if good else "DRIFT"
            ))


        else:
            vlan_match = re.search(
                r"(?m)^vlan 531\s*\n\s*name GUARDIAN_031",
                config
            )

            results.append((
                "GS-04", "VLAN 531",
                "vlan 531 name GUARDIAN_031",
                "PRESENT" if vlan_match else "MISSING/WRONG",
                "OK" if vlan_match else "DRIFT"
            ))


            if name == "S5":
                rogue_vlan = re.search(
                    r"(?m)^vlan 231(?:\s|$)", config
                )

                results.append((
                    "VB-03", "VLAN 231",
                    "ABSENT",
                    "PRESENT" if rogue_vlan else "ABSENT",
                    "DRIFT" if rogue_vlan else "OK"
                ))


        return name, results, None


    except (NetmikoTimeoutException, NetmikoAuthenticationException, Exception) as error:
        return name, [], str(error)


    finally:
        if connection:
            connection.disconnect()


def run_cycle(cycle):
    print(f"\n{'=' * 60}")
    print(f"CYCLE {cycle} - {datetime.now().isoformat(timespec='seconds')}")
    print("=" * 60)


    drift_devices = []


    with ThreadPoolExecutor(max_workers=desired["guardian"]["max_workers"]) as executor:
        futures = {
            executor.submit(check_device, name, cycle): name
            for name in DEVICES
        }


        for future in as_completed(futures):
            name, results, error = future.result()


            if error:
                print(f"[UNREACHABLE] {name}: {error}")
                record(cycle, name, "CONNECTION", "SSH", "REACHABLE",
                       error, "UNREACHABLE")

                continue


            device_drift = False


            for code, item, expected, actual, status in results:
                print(f"[{status}] {name} | {code} | {item} | {actual}")
                record(cycle, name, code, item, expected, actual, status)


                if status == "DRIFT":
                    device_drift = True


            if device_drift:
                drift_devices.append(name)


    return drift_devices


def main():
    init_csv()
    cycle = 0


    print("AUTONOMOUS NETWORK GUARDIAN - WATCH MODE")
    print(f"NPM: {XYZ}")
    print(f"Devices: {len(DEVICES)}")
    print(f"Polling interval: {POLL} seconds")


    while True:
        cycle += 1
        run_cycle(cycle)
        print(f"\nNext cycle in {POLL} seconds. Press CTRL+C to stop.")
        time.sleep(POLL)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nGuardian stopped by operator.")

