#!/usr/bin/env python3
"""
DataRedactor: PII Detection & Redaction Tool
Author: Abhishek Tiwari
"""

import re
import sys
import json
import pandas as pd
from typing import Tuple, Dict, Any

class DataRedactor:
    """Redacts sensitive information from JSON strings"""

    def __init__(self):
        self.patterns = {
            "email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
            "phone": re.compile(r"\b(?:\+91[-\s]?)?[6-9]\d{9}\b"),
            "aadhar": re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
            "pan": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
            "passport": re.compile(r"\b[A-PR-WYa-pr-wy][0-9]{7}\b"),
            "upi_id": re.compile(r"\b[\w.-]+@[\w.-]+\b"),
            "ip_address": re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
            "credit_card": re.compile(r"\b(?:\d[ -]*?){13,16}\b")
        }

    
    # MASKING METHODS
   
    def mask_value(self, value: str, pii_type: str) -> str:
        if pii_type == "email":
            user, domain = value.split("@")
            return f"{user[0]}{'*'*(len(user)-2)}{user[-1]}@{domain}" if len(user) > 2 else f"{'*'*len(user)}@{domain}"
        if pii_type == "phone":
            return value[:2] + "XXXXXX" + value[-2:]
        if pii_type == "aadhar":
            return value[:2] + "XXXXXXXX" + value[-2:]
        if pii_type == "pan":
            return "XXXXX" + value[5:9] + "X"
        if pii_type == "passport":
            return value[0] + "XXXXXX" + value[-1]
        if pii_type == "upi_id":
            return "****@" + value.split("@")[1]
        if pii_type == "ip_address":
            return "XXX.XXX.XXX." + value.split(".")[-1]
        if pii_type == "credit_card":
            return "XXXX-XXXX-XXXX-" + value[-4:]
        if isinstance(value, str) and len(value.split()) > 1:
            return " ".join([w[0] + "X"*(len(w)-1) for w in value.split()])
        if isinstance(value, str):
            return value[0] + "XXX" if len(value) > 1 else value
        return value


    # DETECTION & REDACTION
    
    def sanitize_text(self, text: str) -> Tuple[str, bool]:
        pii_found = False
        for key, pattern in self.patterns.items():
            for match in pattern.findall(text):
                text = text.replace(match, self.mask_value(match, key))
                pii_found = True
        return text, pii_found

    def sanitize_json(self, data: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        pii_found = False
        for key, val in data.items():
            if isinstance(val, str):
                redacted, found = self.sanitize_text(val)
                data[key] = redacted
                if found:
                    pii_found = True
            elif isinstance(val, dict):
                redacted_dict, found = self.sanitize_json(val)
                data[key] = redacted_dict
                if found:
                    pii_found = True
            elif isinstance(val, list):
                new_list = []
                for item in val:
                    if isinstance(item, str):
                        redacted, found = self.sanitize_text(item)
                        new_list.append(redacted)
                        if found:
                            pii_found = True
                    elif isinstance(item, dict):
                        redacted_dict, found = self.sanitize_json(item)
                        new_list.append(redacted_dict)
                        if found:
                            pii_found = True
                    else:
                        new_list.append(item)
                data[key] = new_list
        return data, pii_found


# FILE HANDLING

def process_csv(input_file: str, output_file: str):
    df = pd.read_csv(input_file)
    redactor = DataRedactor()
    output_rows = []

    # Automatically detect second column as JSON
    json_column = df.columns[1]

    for _, row in df.iterrows():
        record_id = row[df.columns[0]]
        json_str = row[json_column]

        try:
            data_json = json.loads(json_str)
        except json.JSONDecodeError as e:
            print(f"Skipping record {record_id} due to invalid JSON: {e}")
            continue

        redacted_json, pii_found = redactor.sanitize_json(data_json)
        output_rows.append({
            "record_id": record_id,
            "redacted_data_json": json.dumps(redacted_json),
            "is_pii": pii_found
        })

    pd.DataFrame(output_rows).to_csv(output_file, index=False)
    print(f"Redacted CSV saved: {output_file}")


# MAIN

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python3 {sys.argv[0]} <input_csv>")
        sys.exit(1)

    input_csv = sys.argv[1]
    output_csv = "redacted_output_abhishektiwari130783.csv"
    process_csv(input_csv, output_csv)

