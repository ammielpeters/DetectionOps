import csv
import xml.etree.ElementTree as ET
from pathlib import Path


INPUT_FILE = Path("telemetry/phase5_negative_control.xml")
OUTPUT_FILE = Path("telemetry/phase5_negative_parsed_events.csv")


def strip_namespace(tag):
    """Return the XML tag name without its namespace."""
    return tag.split("}", 1)[-1]


def parse_sysmon_events():
    # Read the exported Sysmon XML as text.
    with open(INPUT_FILE, "r", encoding="utf-16") as file:
        xml_data = file.read()

    # Remove XML declaration if present.
    if "<?xml" in xml_data:
        declaration_end = xml_data.find("?>")
        xml_data = xml_data[declaration_end + 2:]

    # wevtutil can export multiple <Event> documents consecutively.
    # Wrap them in one root element so ElementTree can parse them.
    wrapped_xml = f"<Events>{xml_data}</Events>"

    root = ET.fromstring(wrapped_xml)

    events = []

    for event in root:
        system = None
        event_data = None

        # Find System and EventData regardless of XML namespace.
        for child in event:
            tag = strip_namespace(child.tag)

            if tag == "System":
                system = child

            elif tag == "EventData":
                event_data = child

        if system is None or event_data is None:
            continue

        event_id = ""

        for child in system:
            if strip_namespace(child.tag) == "EventID":
                event_id = child.text or ""
                break

        data = {}

        for item in event_data:
            if strip_namespace(item.tag) == "Data":
                name = item.get("Name")
                value = item.text or ""

                if name:
                    data[name] = value

        events.append({
            "timestamp": data.get("UtcTime", ""),
            "event_id": event_id,
            "image": data.get("Image", ""),
            "command_line": data.get("CommandLine", ""),
            "process_id": data.get("ProcessId", ""),
            "parent_image": data.get("ParentImage", ""),
            "parent_process_id": data.get("ParentProcessId", ""),
            "user": data.get("User", ""),
            "hashes": data.get("Hashes", ""),
            "integrity_level": data.get("IntegrityLevel", ""),
        })

    return events


def save_events(events):
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "timestamp",
        "event_id",
        "image",
        "command_line",
        "process_id",
        "parent_image",
        "parent_process_id",
        "user",
        "hashes",
        "integrity_level",
    ]

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(events)


if __name__ == "__main__":

    print("=" * 60)
    print("DetectionOps - Sysmon Telemetry Parser")
    print("=" * 60)

    events = parse_sysmon_events()

    save_events(events)

    print(f"\nParsed events: {len(events)}")
    print(f"Output file: {OUTPUT_FILE}")
    print("\nParsing completed successfully.")
