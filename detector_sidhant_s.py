#!/usr/bin/env python3

import csv
import json
import re
import sys
from copy import deepcopy

PHONE_RE = re.compile(r"\b(\d{10})\b")
AADHAR_RE = re.compile(r"\b(?:\d{4}\s?\d{4}\s?\d{4}|\d{12})\b")
PASSPORT_RE = re.compile(r"\b[A-Z]{1,2}\d{6,7}\b", re.IGNORECASE)
UPI_RE = re.compile(r"\b[\w.\-]{1,64}@[a-zA-Z0-9_\-\.]{2,64}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")

def mask_phone(s):
    s = str(s)
    m = PHONE_RE.search(s)
    if not m:
        return "[REDACTED_PHONE]"
    v = m.group(1)
    if len(v) == 10:
        return v[:2] + 'XXXXXX' + v[-2:]
    return '[REDACTED_PHONE]'

def mask_aadhar(s):
    s = str(s)
    m = AADHAR_RE.search(s)
    if not m:
        return '[REDACTED_AADHAR]'
    v = re.sub(r"\s+", "", m.group(0))
    return 'XXXXXXXX' + v[-4:]

def mask_passport(s):
    s = str(s)
    m = PASSPORT_RE.search(s)
    if not m:
        return '[REDACTED_PASSPORT]'
    v = m.group(0)
    if len(v) <= 3:
        return 'X' * len(v)
    return v[0] + 'X' * (len(v) - 3) + v[-2:]

def mask_upi(s):
    s = str(s)
    m = UPI_RE.search(s)
    if not m:
        return '[REDACTED_UPI]'
    v = m.group(0)
    if '@' in v:
        local, domain = v.split('@', 1)
        if len(local) <= 2:
            local_masked = local[0] + 'X'
        else:
            local_masked = local[:2] + 'X' * (len(local) - 2)
        return local_masked + '@' + domain
    return '[REDACTED_UPI]'

def mask_email(s):
    s = str(s)
    if '@' not in s:
        return '[REDACTED_EMAIL]'
    local, domain = s.split('@', 1)
    if len(local) <= 2:
        local_masked = local[0] + 'X'
    else:
        local_masked = local[:2] + 'X' * (len(local) - 2)
    return local_masked + '@' + domain

def mask_name_full(name):
    if not name or not isinstance(name, str):
        return '[REDACTED_NAME]'
    parts = name.split()
    masked_parts = []
    for p in parts:
        if len(p) == 1:
            masked_parts.append(p)
        else:
            masked_parts.append(p[0] + 'X' * (len(p) - 1))
    return ' '.join(masked_parts)

def mask_address(s):
    return '[REDACTED_ADDRESS]'

def mask_ip(s):
    s = str(s)
    m = IPV4_RE.search(s)
    if not m:
        return '[REDACTED_IP]'
    ip = m.group(0)
    parts = ip.split('.')
    if len(parts) == 4:
        return '.'.join(parts[:3] + ['XXX'])
    return '[REDACTED_IP]'

def detect_standalone_pii(record_values):
    detected = {}
    for k, v in record_values.items():
        if v is None:
            continue
        s = str(v)
        if PHONE_RE.search(s):
            detected['phone'] = (k, s)
            break
    for k, v in record_values.items():
        if v is None:
            continue
        if AADHAR_RE.search(str(v)):
            detected['aadhar'] = (k, str(v))
            break
    for k, v in record_values.items():
        if v is None:
            continue
        if PASSPORT_RE.search(str(v)):
            detected['passport'] = (k, str(v))
            break
    if 'upi_id' in record_values and record_values.get('upi_id'):
        detected['upi'] = ('upi_id', str(record_values.get('upi_id')))
    else:
        for k, v in record_values.items():
            if v is None:
                continue
            if UPI_RE.search(str(v)) and ('@' in str(v)):
                if k.lower() == 'email':
                    continue
                detected['upi'] = (k, str(v))
                break
    return detected

def detect_combinatorial_pii(record_values):
    found = {}
    name_present = False
    if record_values.get('name') and isinstance(record_values.get('name'), str) and len(record_values.get('name').split()) >= 2:
        name_present = True
        found['name'] = ('name', record_values.get('name'))
    elif record_values.get('first_name') and record_values.get('last_name'):
        name_present = True
        found['name'] = ('first_last', f"{record_values.get('first_name')} {record_values.get('last_name')}")
    if record_values.get('email'):
        found['email'] = ('email', str(record_values.get('email')))
    if record_values.get('address') and record_values.get('city') and record_values.get('pin_code'):
        found['address'] = ('address', str(record_values.get('address')))
    else:
        addr_val = record_values.get('address')
        pin = record_values.get('pin_code')
        if addr_val and pin:
            found['address'] = ('address', str(addr_val))
    if record_values.get('device_id'):
        found['device'] = ('device_id', str(record_values.get('device_id')))
    if record_values.get('ip_address'):
        found['ip'] = ('ip_address', str(record_values.get('ip_address')))
    categories = 0
    for cat in ('name', 'email', 'address', 'device', 'ip'):
        if cat in found:
            categories += 1
    return found, categories

def redact_record(data_json):
    record_values = {k: v for k, v in data_json.items()}
    standalone = detect_standalone_pii(record_values)
    combinatorial_found, comb_count = detect_combinatorial_pii(record_values)
    is_pii = False
    redacted = deepcopy(record_values)
    if standalone:
        is_pii = True
        for t, (k, val) in standalone.items():
            if t == 'phone':
                redacted[k] = mask_phone(val)
            elif t == 'aadhar':
                redacted[k] = mask_aadhar(val)
            elif t == 'passport':
                redacted[k] = mask_passport(val)
            elif t == 'upi':
                redacted[k] = mask_upi(val)
    if comb_count >= 2:
        is_pii = True
        for cat, (k, val) in combinatorial_found.items():
            if cat == 'name':
                if k == 'first_last':
                    if 'first_name' in redacted:
                        redacted['first_name'] = mask_name_full(redacted.get('first_name', ''))
                    if 'last_name' in redacted:
                        redacted['last_name'] = mask_name_full(redacted.get('last_name', ''))
                else:
                    redacted[k] = mask_name_full(val)
            elif cat == 'email':
                redacted[k] = mask_email(val)
            elif cat == 'address':
                redacted[k] = mask_address(val)
            elif cat == 'device':
                redacted[k] = '[REDACTED_DEVICE_ID]'
            elif cat == 'ip':
                redacted[k] = mask_ip(val)
    if is_pii:
        for ph_key in ('phone', 'contact', 'mobile'):
            if ph_key in redacted and redacted[ph_key] is not None:
                redacted[ph_key] = mask_phone(redacted[ph_key])
        if 'aadhar' in redacted and redacted['aadhar']:
            redacted['aadhar'] = mask_aadhar(redacted['aadhar'])
        if 'passport' in redacted and redacted['passport']:
            redacted['passport'] = mask_passport(redacted['passport'])
        if 'upi_id' in redacted and redacted['upi_id']:
            redacted['upi_id'] = mask_upi(redacted['upi_id'])
    return redacted, is_pii

def process_csv(input_csv, output_csv):
    with open(input_csv, newline='', encoding='utf-8') as fin, open(output_csv, 'w', newline='', encoding='utf-8') as fout:
        reader = csv.DictReader(fin)
        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        writer = csv.DictWriter(fout, fieldnames=fieldnames)
        writer.writeheader()
        for row in reader:
            rid = row.get('record_id')
            raw_json = row.get('Data_json') or row.get('data_json') or row.get('data')
            try:
                parsed = json.loads(raw_json)
            except Exception:
                parsed = {}
            redacted, is_pii = redact_record(parsed)
            writer.writerow({
                'record_id': rid,
                'redacted_data_json': json.dumps(redacted, ensure_ascii=False),
                'is_pii': str(is_pii)
            })

DEPLOYMENT_MD = r"""
# Deployment proposal — Project Guardian 2.0

## Summary
A hybrid PII detection/redaction system that combines lightweight deterministic rules (regex) with optional NER models for unstructured fields. The detector runs as an API Gateway plugin and as a Sidecar/DaemonSet for internal processing pipelines.

... (truncated for brevity)
"""

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: python3 detector_sidhant_s.py iscp_pii_dataset_-_Sheet1.csv")
        sys.exit(2)
    input_csv = sys.argv[1]
    output_csv = 'redacted_output_sidhant_s.csv'
    process_csv(input_csv, output_csv)
    print(f"Wrote redacted output to: {output_csv}")
    with open('PII_deployment_proposal.md', 'w', encoding='utf-8') as f:
        f.write(DEPLOYMENT_MD)
    print("Wrote deployment proposal to: PII_deployment_proposal.md")
