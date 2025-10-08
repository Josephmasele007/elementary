import xml.etree.ElementTree as ET

def parse_xml(xml_data):
    """Parse XML string to dictionary"""
    root = ET.fromstring(xml_data)
    return {child.tag: child.text for child in root}

def build_xml_response(data: dict):
    """Build XML string from dict"""
    command = ET.Element("COMMAND")
    for key, value in data.items():
        element = ET.SubElement(command, key)
        element.text = str(value) if value is not None else ""
    return ET.tostring(command, encoding="utf-8", method="xml")
