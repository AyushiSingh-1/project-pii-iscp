import sys
import csv
import json
import re

# --- PII Patterns ---
PII_PATTERNS = {
    "phone": re.compile(r"\b[6-9]\d{9}\b"),
    "aadhar": re.compile(r"\b\d{12}\b"),
    "passport": re.compile(r"\b([A-Z][0-9]{7}|[A-Z]{2}[0-9]{6,7}|[A-Z]{1,2}[0-9]{5,7})\b", re.I),
    "upi_id": re.compile(r"\b[\w\.\-]{2,256}@[\w]{2,64}\b", re.I),
    "ip_address": re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"),
    "email": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
}

# --- Combinatorial PII Fields ---
COMB_PII_FIELDS = {
    "name", "email", "address", "device_id", "ip_address"
}

# --- Standalone PII Fields ---
STANDALONE_PII_KEYS = [
    "phone", "aadhar", "passport", "upi_id"
]

def mask_phone(val):
    # Mask: 98XXXXXX10
    return val[:2] + "XXXXXX" + val[-2:]

def mask_aadhar(val):
    # Mask: 12XXXXXXXX34
    return val[:2] + "XXXXXXXX" + val[-2:]

def mask_passport(val):
    # Mask: PXXXXXXX (if 8 chars), else partial mask
    if len(val) == 8:
        return val[0] + "XXXXXXX"
    elif len(val) == 7:
        return val[0] + "XXXXXX"
    return val[0] + "X" * (len(val)-1)

def mask_upi(val):
    # Mask: user@upi -> u***@upi
    parts = val.split("@")
    if len(parts) == 2:
        name = parts[0]
        masked = name[0] + "***" if len(name) > 1 else "***"
        return masked + "@" + parts[1]
    return "[REDACTED_PII]"

def mask_email(val):
    # Mask: joXXX@gmail.com
    parts = val.split("@")
    if len(parts) == 2:
        user = parts[0]
        if len(user) > 2:
            masked_user = user[:2] + "XXX"
        elif len(user) > 0:
            masked_user = user[0] + "XXX"
        else:
            masked_user = "XXX"
        return masked_user + "@" + parts[1]
    return "[REDACTED_PII]"

def mask_name(val):
    # Mask: John Doe -> JXXX DXXX, or for more words
    words = val.split()
    return " ".join([w[0] + "XXX" if len(w) > 1 else w for w in words])

def mask_address(val):
    # Mask everything except city or pin code if present
    return "[REDACTED_PII]"

def mask_ip(val):
    # Mask: 192.168.1.100 -> 192.168.XXX.XXX
    parts = val.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.XXX.XXX"
    return "[REDACTED_PII]"

def mask_device_id(val):
    # Mask all but last 3
    if len(val) > 3:
        return "X" * (len(val)-3) + val[-3:]
    return "XXX"

def redact_record(data):
    """
    Returns: (redacted_dict, is_pii)
    """
    # Convert keys to lower for combinatorial checks
    keys = set(data.keys())
    lower_keys = set(k.lower() for k in keys)

    # Standalone PII
    found_standalone = {}
    for k in keys:
        val = data[k]
        if k in STANDALONE_PII_KEYS:
            # Validate pattern
            patt = PII_PATTERNS.get(k)
            if patt and isinstance(val, str) and patt.fullmatch(val):
                found_standalone[k] = val
            elif k == "phone" and isinstance(val, str) and PII_PATTERNS["phone"].fullmatch(val):
                found_standalone[k] = val
            elif k == "aadhar" and isinstance(val, str) and PII_PATTERNS["aadhar"].fullmatch(val):
                found_standalone[k] = val
            elif k == "passport" and isinstance(val, str) and PII_PATTERNS["passport"].fullmatch(val):
                found_standalone[k] = val
            elif k == "upi_id" and isinstance(val, str) and PII_PATTERNS["upi_id"].fullmatch(val):
                found_standalone[k] = val

    is_pii = bool(found_standalone)

    # Combinatorial PII
    comb_fields_present = []
    for k in COMB_PII_FIELDS:
        if k in lower_keys:
            comb_fields_present.append(k)
    # Extra: Name/Email/Address/Device_id/IP
    combinatorial = []
    for k in keys:
        kl = k.lower()
        if kl in COMB_PII_FIELDS:
            combinatorial.append(kl)
    # Device/IP as PII only if with name/email/address
    comb_present = set(combinatorial)
    strong_ids = {"name", "email", "address"}
    if comb_present & strong_ids and len(comb_present) >= 2:
        is_pii = True
    elif "device_id" in comb_present or "ip_address" in comb_present:
        # Only PII if also name/email/address present
        if ({"device_id", "ip_address"} & comb_present) and (comb_present & strong_ids):
            is_pii = True

    # Redaction logic
    redacted = dict(data)
    # Standalone PII redaction
    for k in found_standalone:
        val = data[k]
        if k == "phone":
            redacted[k] = mask_phone(val)
        elif k == "aadhar":
            redacted[k] = mask_aadhar(val)
        elif k == "passport":
            redacted[k] = mask_passport(val)
        elif k == "upi_id":
            redacted[k] = mask_upi(val)

    # Combinatorial redaction
    if is_pii:
        # Mask name/email/address/device/ip if present
        for k in keys:
            kl = k.lower()
            v = data[k]
            if kl == "name":
                redacted[k] = mask_name(str(v))
            elif kl == "email":
                redacted[k] = mask_email(str(v))
            elif kl == "address":
                redacted[k] = mask_address(str(v))
            elif kl == "ip_address":
                redacted[k] = mask_ip(str(v))
            elif kl == "device_id":
                redacted[k] = mask_device_id(str(v))

    return redacted, is_pii

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py iscp_pii_dataset.csv")
        sys.exit(1)

    input_file = sys.argv[1]
    # Output file name: redacted_output_candidate_full_name.csv
    output_file = "redacted_output_candidate_full_name.csv"

    with open(input_file, newline='', encoding="utf-8") as csvfile, \
         open(output_file, mode='w', newline='', encoding="utf-8") as outfile:

        reader = csv.DictReader(csvfile)
        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            record_id = row['record_id']
            data_json = row['data_json']
            try:
                data = json.loads(data_json)
            except Exception:
                # Malformed, skip or treat as non-PII
                writer.writerow({
                    'record_id': record_id,
                    'redacted_data_json': data_json,
                    'is_pii': False
                })
                continue

            redacted, is_pii = redact_record(data)
            redacted_json = json.dumps(redacted, ensure_ascii=False, separators=(',', ':'))
            writer.writerow({
                'record_id': record_id,
                'redacted_data_json': redacted_json,
                'is_pii': str(is_pii)
            })

if __name__ == "__main__":
    main()
