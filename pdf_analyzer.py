#!/usr/bin/env python3
"""Passive PDF structural extractor based on pdf_file_format_v2.h (rev 2).
Python 3.10+, standard library only. No rendering, execution or network access.
Default: document metadata. Full and compact preserve the original scan data.
Writes FILE_metadata.json, FILE_compact.json or FILE_full.json atomically.
This is a bounded structural extractor, not an ISO conformance validator.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import unicodedata
import zlib
from collections import Counter

VERSION = '4.0.0'
CREDITS = 'Denis Laskov'
METADATA_SCHEMA_VERSION = '4.0'

WS = b'\x00\x09\x0a\x0c\x0d\x20'
DELIM = b'()<>[]/%'
BOUND = WS + DELIM
INT = re.compile(rb'[+-]?[0-9]+\Z')
REAL = re.compile(rb'[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)\Z')
OBJ = re.compile(rb'[0-9]') # Full object header is checked by the bounded lexer.
TAIL = re.compile(rb'(?m)(?<![^\r\n])startxref[\x00\t\n\f\r ]+([0-9]+)[\x00\t\n\f\r ]+(%%EOF)(?=[\r\n]|$)')
ROW = re.compile(rb'([0-9]{10}) ([0-9]{5}) ([nf])(\r\n| \n| \r)')
MAX_DEPTH = 64
MAX_TOKEN = 4 * 1024 * 1024
MAX_NODES = 500_000
MAX_ENTRIES = 200_000
MAX_REVISIONS = 256
MAX_FILTERS = 16
MAX_DIAGNOSTICS = 10_000
MAX_DECODED = 64 * 1024 * 1024
MAX_TOTAL_DECODED = 256 * 1024 * 1024
MAX_FILE = 256 * 1024 * 1024
U64_MAX = (1 << 64) - 1
MAX_HINT_VALUES = 200_000
MAX_TAIL_DIGITS = 20


class ParseError(Exception):
    pass


class Unsupported(ParseError):
    pass


def span(a, b, buffer_id='file'):
    if a < 0 or b < a: raise ParseError('invalid source span')
    return {'offset': a, 'length': b-a, 'buffer_id': buffer_id}


def digest(data):
    return {'length': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
            'crc32': f'{zlib.crc32(data):08x}', 'prefix_hex': data[:32].hex()}


def bytes_value(data):
    return {'length': len(data), 'hex': data.hex()}


def display_text(text):
    """Safe display only: raw PDF bytes and lexical names remain unchanged."""
    return ''.join(f'\\u{ord(c):04x}' if unicodedata.category(c) in ('Cc','Cf','Cs') else c for c in text)


def json_safe(value, seen=None):
    """Validate/normalize JSON types without duplicating the large report.
    Raw PDF strings are byte-derived (Latin-1 or strict Unicode); only filesystem
    surrogates need normalization. The original filesystem bytes are retained.
    """
    if seen is None: seen=set()
    if isinstance(value,str):
        if not value.isascii() and any(0xd800<=ord(c)<=0xdfff for c in value):
            return ''.join(f'\\u{ord(c):04x}' if 0xd800<=ord(c)<=0xdfff else c for c in value)
        return value
    if isinstance(value,float): return value if math.isfinite(value) else None
    if value is None or isinstance(value,(bool,int)): return value
    if isinstance(value,tuple): return [json_safe(x,seen) for x in value]
    if isinstance(value,(dict,list)):
        if id(value) in seen: return value
        seen.add(id(value))
        if isinstance(value,list):
            for i,x in enumerate(value): value[i]=json_safe(x,seen)
        else:
            for k in list(value):
                if not isinstance(k,str): raise ValueError('non-string JSON key')
                key=json_safe(k)
                if key!=k:
                    if key in value: raise ValueError('JSON key collision after surrogate sanitation')
                    value[key]=value.pop(k)
                value[key]=json_safe(value[key],seen)
        return value
    raise TypeError(f'unsupported JSON value: {type(value).__name__}')


def kv(v):
    """Last occurrence is an explicit local projection; original entries remain."""
    if not v or v.get('kind') != 'dictionary':
        return {}
    return {e['decoded_name']: e['value'] for e in v['entries']}


def scalar(v, default=None):
    if v is None:
        return default
    if v['kind'] in ('integer', 'real', 'boolean', 'name'):
        return v['value']
    return default


def integer(v, default=None):
    return v['value'] if v and v['kind'] == 'integer' else default


def array(v):
    return v['items'] if v and v['kind'] == 'array' else []


def ref(v):
    return (v['object_number'], v['generation']) if v and v['kind'] == 'indirect_ref' else None


def as_bytes(v):
    return bytes.fromhex(v['decoded_bytes']['hex']) if v and v['kind'] in ('literal_string', 'hex_string') else None


# ISO PDFDocEncoding mapping; corroborated by pypdf generic/_utils.py.
# Undefined positions are distinguished from the valid NUL byte.
PDFDOC_ENCODING = '\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x00\x17˘ˇˆ˙˝˛˚˜ !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~\x00•†‡…—–ƒ⁄‹›−‰„“”‘’‚™ﬁﬂŁŒŠŸŽıłœšž\x00€¡¢£¤¥¦§¨©ª«¬\x00®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ'
PDFDOC_UNDEFINED = frozenset((0x16, 0x7f, 0x9f, 0xad))


def text_string(v):
    """Decode only schema-designated text strings; do not guess byte strings."""
    raw=as_bytes(v)
    if raw is None: return None
    try:
        if raw.startswith(b'\xfe\xff'):
            encoding='UTF-16BE'; text=raw[2:].decode('utf-16-be','strict')
        elif raw.startswith(b'\xef\xbb\xbf'):
            encoding='UTF-8-BOM'; text=raw[3:].decode('utf-8','strict')
        else:
            encoding='PDFDocEncoding'
            if any(c in PDFDOC_UNDEFINED for c in raw):
                return {'status':'invalid_encoding','encoding':encoding,'undefined_byte_offsets':[i for i,c in enumerate(raw) if c in PDFDOC_UNDEFINED][:1024], 'decoded_bytes':bytes_value(raw)}
            text=''.join(PDFDOC_ENCODING[c] for c in raw)
        return {'status':'decoded','encoding':encoding,'text':text,'display':display_text(text)}
    except UnicodeError as exc:
        return {'status':'invalid_encoding','encoding':encoding,'error':str(exc),'decoded_bytes':bytes_value(raw)}


TEXT_KEYS = {
    'catalog': ('Lang',), 'filespec': ('UF','Desc'),
    'annotation': ('Contents','NM'), 'field': ('T','TU','TM','DS'),
    'font_descriptor': ('FontFamily',), 'signature': ('Name','Location','Reason','ContactInfo'),
    'document_info': ('Title','Author','Subject','Keywords','Creator','Producer'),
}
DATE_KEYS = {'page':('LastModified',), 'form_xobject':('LastModified',), 'annotation':('M',), 'signature':('M',), 'embedded_file_params':('CreationDate','ModDate'), 'document_info':('CreationDate','ModDate')}


def pdf_date(v):
    raw=as_bytes(v)
    if raw is None: return None
    import datetime
    try: txt=raw.decode('ascii')
    except UnicodeError: return {'status':'invalid_encoding','raw':bytes_value(raw)}
    match=re.fullmatch(r'D:([0-9]{4})([0-9]{2})?([0-9]{2})?([0-9]{2})?([0-9]{2})?([0-9]{2})?(Z|[+-][0-9]{2}(?:\'[0-9]{2}\'?)?)?',txt)
    if not match: return {'status':'invalid_syntax','text':txt,'display':display_text(txt)}
    names=('year','month','day','hour','minute','second')
    parts={k:int(x) if x is not None else None for k,x in zip(names,match.groups()[:6])}
    zone=match[7]; valid=True
    try:
        datetime.datetime(parts['year'],parts['month'] if parts['month'] is not None else 1,parts['day'] if parts['day'] is not None else 1,parts['hour'] or 0,parts['minute'] or 0,parts['second'] or 0)
        if zone and zone!='Z':
            zz=zone[1:].split("'"); valid=int(zz[0])<=23 and (len(zz)<2 or int(zz[1])<=59)
    except (ValueError,OverflowError): valid=False
    return {'status':'parsed' if valid else 'invalid_components','text':txt,'components':parts,'timezone':zone}


def nonnegative(v, label):
    n = integer(v)
    if n is None or not 0 <= n <= U64_MAX:
        raise ParseError(f'{label} must be a nonnegative integer')
    return n


def bounded(data, maximum=MAX_DECODED):
    if len(data) > maximum:
        raise ParseError('decoded byte limit exceeded')
    return data


class Lexer:
    def __init__(self, data, owner, pos=0, end=None, buffer_id='file'):
        self.data, self.owner, self.p = data, owner, pos
        self.end = len(data) if end is None else end
        self.id = buffer_id

    def loc(self, a, b=None):
        return span(a, self.p if b is None else b, self.id)

    def skip(self):
        while self.p < self.end:
            c = self.data[self.p]
            if c in WS:
                self.p += 1
            elif c == 37:
                a = self.p
                while self.p < self.end and self.data[self.p] not in b'\r\n':
                    self.p += 1
                self.owner.comment(self.id, a, self.p, self.data)
            else:
                break

    def match(self, word):
        p = self.p + len(word)
        return (p <= self.end and self.data.startswith(word, self.p) and
                (p == self.end or self.data[p] in BOUND))

    def word(self):
        self.skip()
        a = self.p
        while self.p < self.end and self.data[self.p] not in BOUND:
            self.p += 1
            if self.p-a > MAX_TOKEN:
                raise ParseError('token limit exceeded')
        if self.p == a:
            raise ParseError(f'expected token at {self.id}:{a}')
        return self.data[a:self.p]

    def expect(self, word):
        self.skip()
        a = self.p
        if not self.match(word):
            raise ParseError(f'expected {word!r} at {self.id}:{a}')
        self.p += len(word)
        return self.loc(a)

    def unsigned(self, diagnose=True):
        self.skip()
        a = self.p
        w = self.word()
        if not w.isdigit() or len(w) > 20:
            raise ParseError(f'invalid unsigned integer at {self.id}:{a}')
        if diagnose and len(w)>1 and w.startswith(b'0'):
            self.owner.note('leading_zero_unsigned_token', self.loc(a))
        n=int(w)
        if n>U64_MAX: raise ParseError('unsigned integer exceeds uint64')
        return n, self.loc(a)

    def value(self, depth=0, refs=True):
        self.skip()
        a = self.p
        self.owner.nodes += 1
        if self.owner.nodes > MAX_NODES or depth > MAX_DEPTH:
            raise ParseError('value count or nesting limit exceeded')
        if a >= self.end:
            raise ParseError(f'unexpected end of {self.id}')
        d = self.data
        c = d[a]
        result = {}
        if a+2<=self.end and d.startswith(b'<<', a):
            self.p += 2
            entries, seen = [], set()
            while True:
                self.skip()
                if self.p+2 <= self.end and d.startswith(b'>>', self.p):
                    self.p += 2
                    break
                if self.p >= self.end or d[self.p] != 47:
                    raise ParseError(f'expected dictionary key at {self.id}:{self.p}')
                key = self.value(depth+1, refs)
                name = key['value']
                if name in seen:
                    self.owner.note('duplicate_dictionary_key', key['source'], name)
                seen.add(name)
                entries.append({'raw_name': key['source'], 'raw_name_hex': key['raw_hex'],
                                'decoded_name': name, 'decoded_name_hex': key['decoded_bytes']['hex'], 'decoded_name_display': display_text(name),
                                'value': self.value(depth+1, refs)})
            result = {'kind': 'dictionary', 'entries': entries}
        elif c == 91:
            self.p += 1
            items = []
            while True:
                self.skip()
                if self.p >= self.end:
                    raise ParseError('unterminated array')
                if d[self.p] == 93:
                    self.p += 1
                    break
                items.append(self.value(depth+1, refs))
            result = {'kind': 'array', 'items': items}
        elif c == 47:
            self.p += 1
            while self.p < self.end and d[self.p] not in BOUND:
                self.p += 1
                if self.p-a > MAX_TOKEN:
                    raise ParseError('name length limit exceeded')
            raw = d[a+1:self.p]
            if re.search(rb'#(?![0-9a-fA-F]{2})', raw):
                self.owner.note('invalid_name_escape', self.loc(a))
            decoded = re.sub(rb'#([0-9a-fA-F]{2})', lambda m: bytes([int(m[1],16)]), raw)
            if b'\x00' in decoded:
                self.owner.note('nul_in_name', self.loc(a))
            result = {'kind': 'name', 'value': decoded.decode('latin1'), 'display': display_text(decoded.decode('latin1')), 'decoded_bytes': bytes_value(decoded)}
        elif c == 40:
            self.p += 1
            level, out = 1, bytearray()
            while self.p < self.end:
                if self.p-a > MAX_TOKEN:
                    raise ParseError('literal string length limit exceeded')
                x = d[self.p]; self.p += 1
                if x == 92:
                    if self.p == self.end:
                        break
                    x = d[self.p]; self.p += 1
                    if x in b'\r\n':
                        if x == 13 and self.p < self.end and d[self.p] == 10:
                            self.p += 1
                    elif 48 <= x <= 55:
                        seq = bytes([x])
                        for _ in range(2):
                            if self.p < self.end and 48 <= d[self.p] <= 55:
                                seq += bytes([d[self.p]]); self.p += 1
                            else: break
                        out.append(int(seq, 8) & 255)
                    else:
                        out.append({110:10,114:13,116:9,98:8,102:12}.get(x,x))
                elif x == 40:
                    level += 1; out.append(x)
                elif x == 41:
                    level -= 1
                    if level == 0: break
                    out.append(x)
                elif x in b'\r\n':
                    if x == 13 and self.p < self.end and d[self.p] == 10: self.p += 1
                    out.append(10)
                else: out.append(x)
            if level:
                raise ParseError('unterminated literal string')
            result = {'kind': 'literal_string', 'decoded_bytes': bytes_value(out)}
        elif c == 60:
            b = d.find(b'>', a+1, min(self.end, a+MAX_TOKEN+1))
            if b < 0:
                raise ParseError('unterminated or oversized hex string')
            raw = d[a+1:b].translate(None, WS)
            if re.search(rb'[^0-9A-Fa-f]', raw):
                raise ParseError('invalid hex string digit')
            self.p = b+1
            result = {'kind': 'hex_string', 'decoded_bytes': bytes_value(bytes.fromhex((raw+b'0'*(len(raw)%2)).decode()))}
        else:
            w = self.word()
            if w in (b'true', b'false', b'null'):
                result = {'kind': 'null'} if w == b'null' else {'kind': 'boolean', 'value': w == b'true'}
            elif INT.fullmatch(w):
                if len(w)>256:
                    raise ParseError('integer digit limit exceeded')
                n = int(w)
                result = {'kind': 'integer', 'value': n, 'fits_int64': -(1<<63)<=n<(1<<63)}
                if refs and w.isdigit() and 0<n<=U64_MAX:
                    save = self.p
                    try:
                        g, gs = self.unsigned(diagnose=False)
                        if g > 65535: raise ParseError('reference generation out of range')
                        self.expect(b'R')
                        result = {'kind': 'indirect_ref', 'object_number': n, 'generation': g}
                        if len(w)>1 and w.startswith(b'0'):
                            self.owner.note('leading_zero_object_number', self.loc(a))
                        if gs['length']>1 and self.data[gs['offset']]==48:
                            self.owner.note('leading_zero_generation',gs)
                    except ParseError:
                        self.p = save
            elif REAL.fullmatch(w):
                x = float(w)
                result = {'kind': 'real', 'value': x if math.isfinite(x) else None, 'exact_ascii': w.decode(), 'finite_approximation':math.isfinite(x)}
                if not math.isfinite(x): self.owner.note('real_float_overflow',self.loc(a))
            else:
                raise ParseError(f'unrecognized value at {self.id}:{a}: {w[:40]!r}')
        result['source'] = self.loc(a)
        if result['kind'] in ('literal_string','hex_string'):
            result['byte_display']=display_text(bytes.fromhex(result['decoded_bytes']['hex']).decode('latin1'))
        if result['kind'] not in ('dictionary','array'):
            result['raw_hex'] = d[a:self.p].hex()
        return result


def flag_view(n, mapping):
    if n is None: return None
    mask = n & 0xffffffff
    known = sum(1<<(b-1) for b in mapping)
    return {'raw_integer': n, 'uint32': mask, 'hex': f'0x{mask:08x}',
            'fits_32_bit': -(1<<31)<=n<=0xffffffff, 'bits': [{'bit':b,'set':bool(mask & (1<<(b-1))),'name':mapping.get(b)} for b in range(1,33)],
            'flags': {name: bool(mask & (1<<(b-1))) for b,name in mapping.items()},
            'unmapped_set_bits': [b for b in range(1,33) if mask & ~known & (1<<(b-1))]}


PERM = dict(zip((3,4,5,6,9,10,11,12), 'print modify copy annotate fill_forms accessibility assemble highres_print'.split()))
ANNOT = dict(enumerate('invisible hidden print no_zoom no_rotate no_view read_only locked toggle_noview locked_contents'.split(),1))
FONT = dict(zip((1,2,3,4,6,7,17,18,19),'fixed_pitch serif symbolic script nonsymbolic italic all_cap small_cap force_bold'.split()))
FIELD = {1:'read_only',2:'required',3:'no_export'}
FIELD_TYPES = {'Tx':dict(zip((13,14,21,23,24,25,26),'multiline password file_select do_not_spell do_not_scroll comb rich_text'.split())),
               'Btn':dict(zip((15,16,17,26),'no_toggle_off radio pushbutton radios_in_unison'.split())),
               'Ch':dict(zip((18,19,20,22,23,27),'combo edit sort multiselect do_not_spell commit_on_change'.split()))}
FILTER_ALIASES = {'AHx':'ASCIIHexDecode','A85':'ASCII85Decode','LZW':'LZWDecode','Fl':'FlateDecode','RL':'RunLengthDecode','CCF':'CCITTFaxDecode','DCT':'DCTDecode'}


def predictor(data, params, limit):
    p = kv(params)
    for k in ('Predictor','Colors','BitsPerComponent','Columns','EarlyChange'):
        if k in p and p[k]['kind']!='null' and integer(p[k]) is None: raise ParseError(f'invalid predictor parameter /{k}')
    pr = integer(p.get('Predictor'),1)
    if pr == 1: return bounded(data,limit)
    colors, bits, cols = (integer(p.get(k),v) for k,v in [('Colors',1),('BitsPerComponent',8),('Columns',1)])
    if colors <= 0 or cols <= 0 or bits not in (1,2,4,8,16):
        raise ParseError('invalid predictor geometry')
    row = (colors*bits*cols+7)//8
    bpp = max(1,(colors*bits+7)//8)
    if row > limit: raise ParseError('predictor row limit exceeded')
    out = bytearray()
    if pr == 2:
        if len(data)%row: raise ParseError('partial TIFF predictor row')
        # Packed MSB-first samples, preserving unused row padding.
        samples = colors*cols; mask = (1<<bits)-1
        for off in range(0,len(data),row):
            r = bytearray(data[off:off+row])
            for i in range(colors,samples):
                def get(j):
                    pos=j*bits; idx=pos//8
                    return int.from_bytes(r[idx:idx+(2 if bits==16 else 1)],'big') >> (0 if bits==16 else 8-bits-pos%8) & mask
                value=(get(i)+get(i-colors))&mask
                pos=i*bits; idx=pos//8
                if bits==16: r[idx:idx+2]=value.to_bytes(2,'big')
                else:
                    shift=8-bits-pos%8; r[idx]=(r[idx]&~(mask<<shift))|(value<<shift)
            out.extend(r)
    elif 10<=pr<=15:
        if len(data)%(row+1): raise ParseError('partial PNG predictor row')
        prev=bytearray(row)
        for off in range(0,len(data),row+1):
            f=data[off]; r=bytearray(data[off+1:off+1+row])
            if f>4: raise ParseError('invalid PNG predictor byte')
            for i in range(row):
                a=r[i-bpp] if i>=bpp else 0; b=prev[i]; c=prev[i-bpp] if i>=bpp else 0
                if f==4:
                    q=a+b-c; da,db,dc=abs(q-a),abs(q-b),abs(q-c)
                    pred=a if da<=db and da<=dc else b if db<=dc else c
                else: pred=(0,a,b,(a+b)//2)[f]
                r[i]=(r[i]+pred)&255
            out.extend(r); prev=r
    else: raise Unsupported(f'Predictor {pr}')
    return bounded(out,limit)


def lzw(data, early, limit):
    if early not in (0,1): raise ParseError('invalid LZW EarlyChange')
    table=[bytes([i]) for i in range(256)]+[None,None]; width=9; pos=0; prev=None; out=bytearray()
    while pos+width<=len(data)*8:
        i=pos//8; shift=pos%8
        code=(int.from_bytes(data[i:i+3].ljust(3,b'\0'),'big')>>(24-shift-width))&((1<<width)-1)
        pos+=width
        if code==256: table=table[:258]; width=9; prev=None; continue
        if code==257: return bytes(out), {'consumed_bits':pos,'remaining_bits':len(data)*8-pos}
        if code<len(table) and table[code] is not None: entry=table[code]
        elif code==len(table) and prev is not None: entry=prev+prev[:1]
        else: raise ParseError('invalid LZW code')
        if len(out)+len(entry)>limit: raise ParseError('LZW output limit exceeded')
        out.extend(entry)
        if prev is not None and len(table)<4096:
            table.append(prev+entry[:1])
            if width<12 and len(table)+early==(1<<width): width+=1
        prev=entry
    raise ParseError('LZW EOD missing')


def decode_stage(name, data, params, limit):
    meta={}
    if name=='FlateDecode':
        if len(data)<2: raise ParseError('truncated zlib header')
        cmf,flg=data[:2]; meta['zlib']={'cmf':cmf,'flg':flg,'cm':cmf&15,'cinfo':cmf>>4,'fcheck':flg&31,'fdict':bool(flg&32),'flevel':flg>>6,'header_check':(cmf*256+flg)%31==0}
        if cmf&15!=8 or cmf>>4>7 or not meta['zlib']['header_check']: raise ParseError('invalid zlib header')
        if flg&32: raise Unsupported('zlib preset dictionary')
        if len(data)>2:
            bt=(data[2]>>1)&3; meta['first_deflate_block']={'bfinal':data[2]&1,'btype':bt}
            if bt==0 and len(data)>=7:
                a,b=int.from_bytes(data[3:5],'little'),int.from_bytes(data[5:7],'little')
                meta['first_deflate_block'].update(len=a,nlen=b,complement_valid=a^b==65535)
            elif bt==2 and len(data)>=5:
                h=int.from_bytes(data[2:5],'little')>>3
                meta['first_deflate_block'].update(hlit=(h&31)+257,hdist=((h>>5)&31)+1,hclen=((h>>10)&15)+4)
        z=zlib.decompressobj(); out=z.decompress(data,limit+1)
        if len(out)>limit or z.unconsumed_tail: raise ParseError('Flate output limit exceeded')
        if not z.eof: raise ParseError('incomplete zlib member')
        consumed=len(data)-len(z.unused_data)
        meta['zlib'].update(adler32_be=data[consumed-4:consumed].hex(),adler32_calculated=f'{zlib.adler32(out):08x}',trailing_bytes=len(z.unused_data))
        out=predictor(out,params,limit)
    elif name=='ASCIIHexDecode':
        end=data.find(b'>')
        if end<0: raise ParseError('ASCIIHex EOD missing')
        raw=data[:end].translate(None,WS)
        if re.search(rb'[^0-9A-Fa-f]',raw): raise ParseError('invalid ASCIIHex digit')
        if (len(raw)+1)//2>limit: raise ParseError('ASCIIHex output limit exceeded')
        out=bytes.fromhex((raw+b'0'*(len(raw)%2)).decode()); meta['trailing_bytes']=len(data)-end-1
    elif name=='ASCII85Decode':
        end=data.find(b'~>')
        if end<0: raise ParseError('ASCII85 EOD missing')
        raw=data[:end].translate(None,WS)
        if not re.fullmatch(rb'[!-uz]*',raw): raise ParseError('invalid ASCII85 character')
        # a85decode accepts a one-character tail; PDF does not.
        if len(raw.rsplit(b'z',1)[-1])%5==1: raise ParseError('invalid ASCII85 final group')
        if raw.count(b'z')*4+(len(raw)-raw.count(b'z'))*4//5>limit: raise ParseError('ASCII85 output limit exceeded')
        out=base64.a85decode(raw,adobe=False,ignorechars=b''); meta['trailing_bytes']=len(data)-end-2
    elif name=='RunLengthDecode':
        out=bytearray(); i=0
        while i<len(data):
            c=data[i]; i+=1
            if c==128: break
            n=c+1 if c<128 else 257-c
            if len(out)+n>limit: raise ParseError('RunLength output limit exceeded')
            if c<128:
                if i+n>len(data): raise ParseError('truncated RunLength literal')
                out.extend(data[i:i+n]); i+=n
            else:
                if i>=len(data): raise ParseError('truncated RunLength repeat')
                out.extend(data[i:i+1]*n); i+=1
        else: raise ParseError('RunLength EOD missing')
        meta['trailing_bytes']=len(data)-i
    elif name=='LZWDecode':
        out,meta=lzw(data,integer(kv(params).get('EarlyChange'),1),limit); out=predictor(out,params,limit)
    elif name=='Crypt' and scalar(kv(params).get('Name'),'Identity')=='Identity': out=data
    else: raise Unsupported(f'filter {name}')
    return bytes(bounded(out,limit)),meta


# Typed projections preserve the original typed values, including explicit null.
VIEW_KEYS = {
    'catalog': 'Pages Version Extensions Names Dests Outlines PageLabels PageLayout PageMode ViewerPreferences OpenAction AA AcroForm Metadata StructTreeRoot MarkInfo Lang OCProperties OutputIntents Perms AF Collection URI Threads SpiderInfo PieceInfo Legal Requirements NeedsRendering DSS DPartRoot',
    'page_tree': 'Parent Kids Count Resources MediaBox CropBox Rotate',
    'page': 'Parent Resources Contents Annots AA MediaBox CropBox BleedBox TrimBox ArtBox Rotate UserUnit Group Metadata AF LastModified BoxColorInfo Thumb B Dur Trans PieceInfo StructParents ID PZ SeparationInfo Tabs TemplateInstantiated PresSteps VP OutputIntents DPart',
    'image': 'Width Height BitsPerComponent ColorSpace Decode Mask SMask SMaskInData ImageMask Interpolate Intent Alternates Name StructParent ID OPI Metadata OC AF',
    'form_xobject': 'BBox Matrix Resources Group OC FormType Ref Metadata PieceInfo LastModified StructParent StructParents OPI Name AF',
    'font': 'Subtype BaseFont Encoding ToUnicode DescendantFonts FontDescriptor Widths FirstChar LastChar W DW W2 DW2 CharProcs FontMatrix CIDToGIDMap Name FontBBox Resources CIDSystemInfo',
    'font_descriptor': 'FontName FontFamily FontStretch FontWeight Flags FontBBox ItalicAngle Ascent Descent Leading CapHeight XHeight StemV StemH AvgWidth MaxWidth MissingWidth FontFile FontFile2 FontFile3 CharSet Style Lang FD CIDSet',
    'function': 'FunctionType Domain Range Size BitsPerSample Order Encode Decode C0 C1 N Functions Bounds',
    'filespec': 'F UF EF RF Desc AFRelationship FS DOS Mac Unix ID V CI',
    'embedded_file': 'Subtype Params', 'embedded_file_params': 'Size CheckSum CreationDate ModDate Mac',
    'annotation': 'Subtype Rect Contents P AP AS A AA FS OC NM M Border C StructParent AF F',
    'field': 'FT Parent Kids T TU TM V DV AA Ff Opt MaxLen DA Q DS RV TI I Lock SV',
    'acroform': 'Fields NeedAppearances SigFlags CO DR DA Q XFA',
    'action': 'S Next', 'signature': 'Filter SubFilter ByteRange Contents Reference Type Name M Location Reason ContactInfo Cert PropBuild PropAuthTime PropAuthType Changes',
    'encryption': 'Filter SubFilter V R Length P O U OE UE Perms CF StmF StrF EFF EncryptMetadata Recipients',
    'crypt_filter': 'CFM AuthEvent Length Recipients EncryptMetadata',
    'linearization': 'Linearized L H O E N T P',
    'trailer': 'Size Root Info Encrypt ID Prev XRefStm',
    'document_info': 'Title Author Subject Keywords Creator Producer CreationDate ModDate Trapped',
    'object_stream': 'N First Extends', 'xref_stream': 'W Index Size Prev Root Info Encrypt ID XRefStm',
    'predictor': 'Predictor Colors BitsPerComponent Columns EarlyChange',
    'ccitt': 'K Columns Rows EndOfLine EncodedByteAlign EndOfBlock BlackIs1 DamagedRowsBeforeError',
    'dct': 'ColorTransform', 'jbig2': 'JBIG2Globals', 'crypt': 'Name',
}


def projection(kind, d):
    return {k:d.get(k) for k in VIEW_KEYS[kind].split()}


def defaults(d, **values):
    return {k: v if k not in d or d[k]['kind']=='null' else scalar(d[k]) for k,v in values.items()}


def payload_headers(name,data):
    """Inspect the codec envelope, not pixels or entropy-coded samples."""
    if name=='FlateDecode':
        if len(data)<2: return {'status':'truncated_zlib_header','raw_hex':data.hex()}
        cmf,flg=data[:2]
        r={'cmf':cmf,'flg':flg,'raw_hex':data[:2].hex(),'cm':cmf&15,'cinfo':cmf>>4,'window_size':1<<((cmf>>4)+8) if cmf>>4<=7 else None,'fcheck':flg&31,'fdict':bool(flg&32),'flevel':flg>>6,'header_check':(cmf*256+flg)%31==0}
        if flg&32: r['dictid_be']=int.from_bytes(data[2:6],'big') if len(data)>=6 else None
        return r
    if name=='DCTDecode':
        result={'soi':data.startswith(b'\xff\xd8'),'eoi_at_end':data.endswith(b'\xff\xd9'),'segments':[]}; p=2
        if not result['soi']: return result
        while p<len(data) and len(result['segments'])<MAX_ENTRIES:
            a=p
            if data[p]!=255: break
            while p<len(data) and data[p]==255: p+=1
            if p==len(data): break
            m=data[p]; p+=1
            r={'offset':a,'marker':m,'marker_hex':f'ff{m:02x}','ff':255}; result['segments'].append(r)
            if m==217: break
            if m in (1,216) or 208<=m<=215: continue
            if p+2>len(data): r['error']='missing length'; break
            n=int.from_bytes(data[p:p+2],'big'); r['length_be']=n; r['length_be_hex']=data[p:p+2].hex()
            if n<2 or p+n>len(data): r['error']='invalid segment length'; break
            if m in (0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf) and n>=8:
                r.update(precision=data[p+2],height=int.from_bytes(data[p+3:p+5],'big'),width=int.from_bytes(data[p+5:p+7],'big'),components=data[p+7])
            p+=n
            if m==218:
                result['entropy_data_offset']=p; break
        return result
    if name=='JPXDecode':
        result={'bare_codestream':data.startswith(b'\xff\x4f'),'boxes':[]}; p=0
        if result['bare_codestream']: return result
        while p+8<=len(data) and len(result['boxes'])<MAX_ENTRIES:
            n=int.from_bytes(data[p:p+4],'big'); typ=data[p+4:p+8]; head=8; size=n
            if n==1:
                if p+16>len(data): break
                size=int.from_bytes(data[p+8:p+16],'big'); head=16
            elif n==0: size=len(data)-p
            r={'offset':p,'lbox':n,'length_be_hex':data[p:p+4].hex(),'xlbox_be_hex':data[p+8:p+16].hex() if n==1 else None,'type_hex':typ.hex(),'type':typ.decode('latin1'),'length':size,'header_length':head}; result['boxes'].append(r)
            if size<head or p+size>len(data): r['error']='invalid box length'; break
            if typ==b'jp2c': r['soc']=data[p+head:p+head+2]==b'\xff\x4f'
            p+=size
        result['unparsed_suffix_length']=len(data)-p
        return result
    return None


class HintBits:
    def __init__(self, data, offset, end):
        self.data=data; self.pos=offset*8; self.end=end*8; self.count=0
    def group(self, width, count):
        if not 0<=width<=128 or not 0<=count<=MAX_HINT_VALUES-self.count or not 0<=self.pos<=self.end or self.pos+width*count>self.end:
            raise ParseError('hint group exceeds bit/count bounds')
        self.count+=count; out=[]
        for _ in range(count):
            a=self.pos; self.pos+=width
            if not width: out.append(0); continue
            b=(self.pos+7)//8
            out.append((int.from_bytes(self.data[a//8:b],'big')>>(b*8-self.pos))&((1<<width)-1))
        self.pos=(self.pos+7)//8*8
        if self.pos>self.end: raise ParseError('hint padding exceeds buffer')
        return out


def parse_hint_groups(data, page, shared, page_count, shared_offset, shared_end):
    result={}
    if not 0<page_count<=MAX_HINT_VALUES: raise ParseError('hint page count outside limits')
    bits=HintBits(data,36,shared_offset)
    groups={}
    for label,key in (('object_count_delta','object_count_delta_bits'),('page_length_delta','page_length_delta_bits'),('shared_count','shared_count_bits')):
        groups[label]=bits.group(page[key],page_count)
    total=sum(groups['shared_count'])
    for label,key in (('shared_ids','shared_id_bits'),('shared_numerators','shared_numerator_bits')):
        groups[label]=bits.group(page[key],total)
    for label,key in (('content_offset_delta','content_offset_delta_bits'),('content_length_delta','content_length_delta_bits')):
        groups[label]=bits.group(page[key],page_count)
    result['page_groups']=groups
    if shared is not None:
        count=shared['total_group_count']; bits=HintBits(data,shared_offset+24,shared_end)
        groups={'group_length_delta':bits.group(shared['group_length_delta_bits'],count),'signature_present':bits.group(1,count)}
        groups['resource_signature_hex']=[f'{n:032x}' for n in bits.group(128,sum(groups['signature_present']))]
        groups['group_object_count_minus_one']=bits.group(shared['group_object_count_bits'],count)
        result['shared_groups']=groups
    return result


class Analyzer:
    def __init__(self,data,include_streams=False):
        self.data=data; self.include_streams=include_streams; self.nodes=0
        self.notes=[]; self.comments={}; self.objects={}; self.decoded={}; self.total_decoded=0
        self.active=set(); self.all_entries=0; self.encrypted=False; self.buffers={}
        self.indexes={}; self.member_cache={}; self.current={}; self.effective_objects={}
        self.partial=False; self.decode_active=set(); self.members_active=set()

    def note(self,code,where=None,detail=None):
        if len(self.notes)<MAX_DIAGNOSTICS:
            self.notes.append({'code':code,'source':where,'detail':detail})
        else: self.partial=True

    def comment(self,bid,a,b,buf):
        if len(self.comments)<MAX_NODES:
            self.comments[(bid,a)]={'source':span(a,b,bid),'raw':bytes_value(buf[a:b]) if b-a<=MAX_TOKEN else digest(buf[a:b]),'display':display_text(buf[a:b].decode('latin1')) if b-a<=MAX_TOKEN else None}

    def failure(self,code,where,exc):
        self.partial=True; self.note(code,where,str(exc))

    def register(self,bid,buf,source,kind):
        self.total_decoded+=len(buf)
        if self.total_decoded>MAX_TOTAL_DECODED: raise ParseError('total decoded byte limit exceeded')
        self.buffers[bid]={'buffer_id':bid,'kind':kind,'source':source,**digest(buf)}
        if self.include_streams: self.buffers[bid]['base64']=base64.b64encode(buf).decode()

    def object_at(self,off,index=None,bootstrap=False):
        if off in self.objects:
            cached=self.objects[off]; stream=cached.get('stream')
            if index is not None and stream and ref(stream['length_value']):
                if off in self.active or len(self.active)>=MAX_DEPTH: raise ParseError('cyclic cached Length resolution')
                self.active.add(off)
                try:
                    current_length=nonnegative(self.resolve(stream['length_value'],index)['value'],'/Length')
                    if current_length!=stream['declared_length']: raise ParseError('indirect Length changed between revisions; cached span not reused')
                finally: self.active.remove(off)
            return cached
        if off in self.active: raise ParseError('cyclic object/Length resolution')
        if not 0<=off<len(self.data): raise ParseError('object offset out of bounds')
        if not OBJ.match(self.data,off): raise ParseError(f'no object header at offset {off}')
        if len(self.objects)>=MAX_ENTRIES or len(self.active)>=MAX_DEPTH: raise ParseError('object count/dependency limit exceeded')
        self.active.add(off)
        try:
            l=Lexer(self.data,self,off); n,nt=l.unsigned(); g,gt=l.unsigned(); obj=l.expect(b'obj')
            if n==0 or g>65535: raise ParseError('invalid object identifier')
            if g==65535: self.note('in_use_generation_reserved',gt)
            v=l.value(); l.skip(); r={'id':{'object_number':n,'generation':g},'number_token':nt,'generation_token':gt,'obj_keyword':obj,'value_bytes':v['source'],'value':v,'origin':'declared','physical_offset':off}
            if l.match(b'stream'):
                if v['kind']!='dictionary': raise ParseError('stream has no dictionary')
                d=kv(v); a=l.p; l.p+=6; sk=l.loc(a)
                a=l.p; extra=None
                while l.p<l.end and self.data[l.p] in b' \t': l.p+=1
                if l.p!=a:
                    extra=l.loc(a); self.note('nonconforming_stream_opening_gap',extra); a=l.p
                if self.data.startswith(b'\r\n',a): l.p+=2
                elif self.data.startswith(b'\n',a): l.p+=1
                elif self.data.startswith(b'\r',a):
                    l.p+=1; self.note('nonconforming_stream_opening_eol',l.loc(a))
                else: raise ParseError('stream opening EOL missing')
                opening=l.loc(a); start=l.p; length=d.get('Length'); resolved=length
                if ref(length):
                    if bootstrap or index is None: raise Unsupported('bootstrap stream with indirect Length')
                    resolved=self.resolve(length,index)['value']
                count=nonnegative(resolved,'/Length'); end=start+count
                if end>len(self.data): raise ParseError('stream Length exceeds file')
                l.p=end; sep=None
                if self.data.startswith(b'\r\n',end): l.p+=2
                elif self.data[end:end+1] in (b'\n',b'\r'): l.p+=1
                if l.p!=end: sep=l.loc(end)
                e=l.p
                if not l.match(b'endstream'): raise ParseError('endstream absent at declared Length boundary')
                l.p+=9; es=l.loc(e)
                raw=self.data[start:end]
                s={'id':r['id'],'dictionary':v['source'],'stream_keyword':sk,'opening_eol':opening,'raw_data':span(start,end),'separator_eol':sep,'endstream_keyword':es,'length_value':length,'filter_value':d.get('Filter'),'decode_parms':d.get('DecodeParms'),'external_file':d.get('F'),'external_filters':d.get('FFilter'),'external_decode_parms':d.get('FDecodeParms'),'decoded_length_hint':d.get('DL'),'declared_length':count,'extent_origin':'declared','opening_extra_bytes':extra,'raw_digest':digest(raw)}
                if self.include_streams: s['raw_base64']=base64.b64encode(raw).decode()
                r['stream']=s; r['value_kind']='stream'; r['value_bytes']=span(v['source']['offset'],l.p)
            r['endobj_keyword']=l.expect(b'endobj'); r['whole']=span(off,l.p)
            self.objects[off]=r
            return r
        finally: self.active.remove(off)

    def resolve(self,v,index):
        rid=ref(v)
        if rid is None: raise ParseError('expected indirect reference')
        n,g=rid; e=index.get(n)
        if e is None: raise ParseError(f'undefined reference {n} {g} R')
        if e['type']==1 and e['field3']==g:
            obj=self.object_at(e['field2'],index)
            if obj['id']!={'object_number':n,'generation':g}: raise ParseError('xref/object identifier mismatch')
            return obj
        if e['type']==2 and g==0:
            container=index.get(e['field2'])
            if not container or container['type']!=1: raise ParseError('object stream xref missing')
            obj=self.object_at(container['field2'],index)
            if obj['id']!={'object_number':e['field2'],'generation':0}: raise ParseError('object stream identifier mismatch')
            members=self.object_members(obj,index)
            i=e['field3']
            if i>=len(members) or members[i]['id']['object_number']!=n: raise ParseError('object stream member index/number mismatch')
            return members[i]
        raise ParseError(f'free, unsupported or mismatched reference {n} {g} R')

    def deref_value(self,v,index):
        return self.resolve(v,index)['value'] if ref(v) else v

    def decode(self,obj,index=None,xref=False):
        off=obj['physical_offset']
        if off in self.decode_active or len(self.decode_active)>=MAX_DEPTH: raise ParseError('cyclic or excessive stream decode dependency')
        self.decode_active.add(off)
        try: return self._decode(obj,index,xref)
        finally: self.decode_active.remove(off)

    def _decode(self,obj,index=None,xref=False):
        s=obj['stream']; off=obj['physical_offset']; d=kv(obj['value'])
        if off in self.decoded:
            if index is not None and s.get('decode_parameter_refs'):
                for item in s['decode_parameter_refs']:
                    current=self.resolve(item['reference'],index)['value']
                    if current!=item['resolved']: raise ParseError('stream filter parameters changed between revisions; cached output not reused')
            return self.decoded[off]
        if s.get('decode_status') in ('unsupported','error','encrypted','external'): raise Unsupported(s.get('decode_error','stream decoding unavailable'))
        s['filter_stages']=[]; s['decode_parameter_refs']=[]
        if d.get('F') and d['F']['kind']!='null': s.update(decode_status='external',decode_error='external stream not accessed'); raise Unsupported(s['decode_error'])
        if self.encrypted and not xref:
            s.update(decode_status='encrypted',decode_error='encrypted document: no decryption attempted'); raise Unsupported(s['decode_error'])
        raw=s['raw_data']; buf=self.data[raw['offset']:raw['offset']+raw['length']]; src=raw
        try:
            def resolve_parameter(v):
                if ref(v):
                    if index is None: raise Unsupported('indirect filter parameter without revision context')
                    resolved=self.deref_value(v,index); s['decode_parameter_refs'].append({'reference':v,'resolved':resolved}); return resolved
                return v
            fv=resolve_parameter(d.get('Filter')); pv=resolve_parameter(d.get('DecodeParms'))
            filters=[] if fv is None or fv['kind']=='null' else array(fv) if fv['kind']=='array' else [fv]
            params=array(pv) if pv and pv['kind']=='array' else [pv] if pv and pv['kind']!='null' else []
            if len(filters)>MAX_FILTERS: raise ParseError('filter chain limit exceeded')
            if params and len(params)!=len(filters): raise ParseError('Filter/DecodeParms count mismatch')
            for i,f in enumerate(filters):
                f=resolve_parameter(f)
                if f['kind']!='name': raise ParseError('filter is not a name')
                p=params[i] if i<len(params) else None
                p=resolve_parameter(p)
                if p and p['kind'] not in ('dictionary','null'): raise ParseError('DecodeParms item is not dictionary/null')
                original=f['value']; name=FILTER_ALIASES.get(original,original)
                stage={'name':f,'kind':name,'parameters':p,'input':src,'input_digest':digest(buf),'output':None}; s['filter_stages'].append(stage)
                if original!=name: self.note('stream_filter_abbreviation',f['source'],original)
                if xref and name=='Crypt': raise ParseError('Crypt filter prohibited in xref stream')
                pd=kv(p)
                if name in ('FlateDecode','LZWDecode','BrotliDecode'):
                    stage['predictor_parameters']=defaults(pd,Predictor=1,Colors=1,BitsPerComponent=8,Columns=1,EarlyChange=1)
                if name=='CCITTFaxDecode': stage['ccitt_parameters']=defaults(pd,K=0,Columns=1728,Rows=0,EndOfLine=False,EncodedByteAlign=False,EndOfBlock=True,BlackIs1=False,DamagedRowsBeforeError=0)
                if name in ('DCTDecode','JBIG2Decode','Crypt'):
                    stage['typed_parameters']=projection({'DCTDecode':'dct','JBIG2Decode':'jbig2','Crypt':'crypt'}[name],pd)
                headers=payload_headers(name,buf)
                if headers is not None: stage['codec_headers']=headers
                limit=min(MAX_DECODED,MAX_TOTAL_DECODED-self.total_decoded)
                buf,meta=decode_stage(name,buf,p,limit)
                bid=f'stream:{off}:filter:{i}'; self.register(bid,buf,src,'filter_output'); src=span(0,len(buf),bid)
                stage.update(output=src,output_digest=digest(buf),wire_details=meta)
                if meta.get('trailing_bytes',0) or meta.get('zlib',{}).get('trailing_bytes',0): self.note('filter_trailing_bytes',stage['input'],name)
            if not filters:
                bounded(buf,min(MAX_DECODED,MAX_TOTAL_DECODED-self.total_decoded)); bid=f'stream:{off}:decoded'; self.register(bid,buf,src,'unfiltered'); src=span(0,len(buf),bid)
            s.update(decode_status='decoded',decoded_data=src,decoded_digest=digest(buf))
            self.decoded[off]=(buf,src['buffer_id']); return self.decoded[off]
        except (ParseError,ValueError,zlib.error,OverflowError) as exc:
            s.update(decode_status='unsupported' if isinstance(exc,Unsupported) else 'error',decode_error=str(exc)); raise ParseError(str(exc)) from exc

    def entry(self,n,t,b,c,src):
        self.all_entries+=1
        if self.all_entries>MAX_ENTRIES: raise ParseError('xref entry limit exceeded')
        r={'object_number':n,'type':t,'field2':b,'field3':c,'source':src,'origin':'declared','resolved_file_offset':b if t==1 and b<len(self.data) else None}
        if t==0: r.update(next_free_object=b,generation=c)
        elif t==1: r.update(file_offset=b,generation=c)
        elif t==2: r.update(object_stream_number=b,member_index=c)
        else: self.note('unknown_xref_type',src,t)
        if max(n,b,c)>U64_MAX: self.note('xref_uint64_overflow',src)
        if n==0 and (t!=0 or c!=65535): self.note('invalid_object_zero_entry',src)
        if t in (0,1) and c>65535: self.note('xref_generation_out_of_range',src,c)
        if t==1 and (b==0 or b>=len(self.data)): self.note('xref_offset_out_of_range',src,b)
        return r

    def xref_at(self,off):
        if off in self.indexes: return self.indexes[off]
        if not 0<=off<len(self.data): raise ParseError('xref offset out of bounds')
        l=Lexer(self.data,self,off); rows=[]; ranges=[]
        if l.match(b'xref'):
            kw=l.expect(b'xref')
            while True:
                l.skip()
                if l.match(b'trailer'): break
                a=l.p; first,_=l.unsigned(); count,_=l.unsigned()
                if count>MAX_ENTRIES-self.all_entries: raise ParseError('xref subsection count limit exceeded')
                # Only horizontal whitespace is permitted before subsection EOL.
                while l.p<l.end and self.data[l.p] in b' \t': l.p+=1
                if self.data.startswith(b'\r\n',l.p): l.p+=2
                elif self.data[l.p:l.p+1] in (b'\n',b'\r'): l.p+=1
                else: raise ParseError('xref subsection missing EOL')
                ranges.append({'first_object':first,'count':count,'source':l.loc(a)})
                for i in range(count):
                    a=l.p; m=ROW.match(self.data,a)
                    if not m: raise ParseError(f'invalid 20-byte classic xref record at {a}')
                    l.p=m.end(); r=self.entry(first+i,1 if m[3]==b'n' else 0,int(m[1]),int(m[2]),l.loc(a)); r['raw_hex']=m[0].hex(); r['wire_record']={'offset_or_next_free_ascii':m[1].decode(),'space1':32,'generation_ascii':m[2].decode(),'space2':32,'status':m[3].decode(),'status_octet':m[3][0],'terminator_hex':m[4].hex()}; rows.append(r)
            trkw=l.expect(b'trailer'); v=l.value()
            if v['kind']!='dictionary': raise ParseError('trailer is not dictionary')
            result={'kind':'classic','offset':off,'source':span(off,l.p),'xref_keyword':kw,'trailer_keyword':trkw,'subsections':ranges,'entries':rows,'trailer':v}
        else:
            obj=self.object_at(off,bootstrap=True); d=kv(obj['value'])
            if scalar(d.get('Type'))!='XRef' or 'stream' not in obj: raise ParseError('xref target not table or /XRef stream')
            buf,bid=self.decode(obj,xref=True)
            w=[nonnegative(v,'/W') for v in array(d.get('W'))]
            if len(w)!=3 or max(w)>64: raise ParseError('invalid or oversized /W')
            size=nonnegative(d.get('Size'),'/Size'); ix=d.get('Index')
            if ix is not None and ix['kind']!='array': raise ParseError('/Index is not an array')
            values=[nonnegative(v,'/Index') for v in array(ix)] if ix is not None else [0,size]
            if len(values)%2: raise ParseError('odd /Index length')
            stride=sum(w); count=sum(values[1::2]); last=0
            if count>MAX_ENTRIES-self.all_entries: raise ParseError('xref stream entry limit exceeded')
            if count*stride>len(buf): raise ParseError('xref stream records truncated')
            if count*stride!=len(buf): self.note('xref_stream_extra_decoded_bytes',span(count*stride,len(buf),bid))
            p=0
            for a,c in zip(values[::2],values[1::2]):
                if a<last or a+c>size: self.note('invalid_xref_index_range',d.get('Index',obj['value'])['source'],[a,c])
                last=a+c; j=len(ranges)*2; ranges.append({'first_object':a,'count':c,'source':span(ix['items'][j]['source']['offset'],ix['items'][j+1]['source']['offset']+ix['items'][j+1]['source']['length'],ix['source']['buffer_id']) if ix is not None else None})
                for n in range(a,a+c):
                    start=p; fields=[]
                    for j,width in enumerate(w):
                        fields.append(int.from_bytes(buf[p:p+width],'big') if width else int(j==0)); p+=width
                    r=self.entry(n,*fields,span(start,p,bid)); r['raw_hex']=buf[start:p].hex(); rows.append(r)
            result={'kind':'stream','offset':off,'source':obj['whole'],'stream_object':obj['id'],'w':w,'index':ranges,'raw_w':d.get('W'),'raw_index':ix,'decoded_records':span(0,p,bid),'entries':rows,'trailer':obj['value']}
        seen=set()
        for e in rows:
            n=e['object_number']
            if n in seen: self.note('duplicate_xref_object',e['source'],n)
            seen.add(n)
        self.indexes[off]=result; return result

    def object_members(self,obj,index):
        off=obj['physical_offset']
        if off in self.members_active or len(self.members_active)>=MAX_DEPTH: raise ParseError('cyclic or excessive object stream dependency')
        self.members_active.add(off)
        try:
            if off in self.member_cache: self.decode(obj,index)
            return self._object_members(obj,index)
        finally: self.members_active.remove(off)

    def _object_members(self,obj,index):
        off=obj['physical_offset']
        if off in self.member_cache: return self.member_cache[off]
        d=kv(obj['value'])
        if scalar(d.get('Type'))!='ObjStm' or 'stream' not in obj: raise ParseError('not an object stream')
        n=nonnegative(d.get('N'),'/N'); first=nonnegative(d.get('First'),'/First')
        buf,bid=self.decode(obj,index)
        if n>MAX_ENTRIES or first>len(buf): raise ParseError('object stream N/First out of bounds')
        l=Lexer(buf,self,0,first,bid); pairs=[]; seen=set()
        for _ in range(n):
            num,nt=l.unsigned(); rel,rt=l.unsigned()
            if num==0 or num in seen or (not pairs and rel!=0) or (pairs and rel<=pairs[-1][1]) or first+rel>=len(buf): raise ParseError('invalid object stream member number/offset')
            seen.add(num); pairs.append((num,rel,nt,rt))
        l.skip()
        if l.p!=first: raise ParseError('extra object stream header bytes')
        members=[]
        for i,(num,rel,nt,rt) in enumerate(pairs):
            a=first+rel; end=first+pairs[i+1][1] if i+1<n else len(buf)
            l=Lexer(buf,self,a,end,bid); v=l.value(); l.skip()
            if l.p!=end: raise ParseError('extra data after object stream member')
            members.append({'id':{'object_number':num,'generation':0},'origin':'declared','physical_offset':None,'container_offset':off,'member_index':i,'relative_offset':rel,'decoded_value':v['source'],'number_token':nt,'offset_token':rt,'value':v})
        obj['object_stream']={'n':n,'first':first,'extends':d.get('Extends'),'members':members}
        self.member_cache[off]=members; return members

    def resolve_tail(self,m):
        if len(m[1])>20: raise ParseError('startxref integer too large')
        off=int(m[1]); x=self.xref_at(off)
        if x['source']['offset']+x['source']['length']>m.start():
            raise ParseError('xref target overlaps or follows its startxref')
        a=m.end(); e=a
        if self.data.startswith(b'\r\n',a): e+=2
        elif self.data[a:a+1] in (b'\r',b'\n'): e+=1
        return {'startxref_keyword':span(m.start(),m.start()+9),'offset_token':span(m.start(1),m.end(1)),'xref_offset':off,'resolved_xref_offset':off,'eof_marker':span(m.start(2),m.end(2)),'eof_raw_hex':m[2].hex(),'final_eol':span(a,e) if e>a else None,'end':e}

    def revisions(self):
        candidates=[]
        for m in TAIL.finditer(self.data):
            if len(candidates)>=MAX_REVISIONS*4: self.failure('tail_candidate_limit',None,'too many tail markers'); break
            candidates.append(m)
        self.tail_candidates=[{'source':span(m.start(),m.end()),'declared_offset_ascii':m[1][:256].decode(),'status':'unvalidated'} for m in candidates]
        tail=None
        # Do not accept an unverified marker as a revision.
        for i in range(len(candidates)-1,-1,-1):
            m=candidates[i]
            try:
                tail=self.resolve_tail(m); self.tail_candidates[i]['status']='validated_target'; break
            except ParseError as exc:
                self.tail_candidates[i]['status']='invalid_target'; self.failure('invalid_startxref',span(m.start(),m.end()),exc)
        if tail is None: self.failure('no_valid_startxref',None,'no declared index could be parsed'); return [],None
        newest=tail; off=tail['xref_offset']; visited=set(); revisions=[]
        while off is not None:
            if off in visited or len(revisions)>=MAX_REVISIONS:
                self.failure('xref_chain_cycle_or_limit',None,off); break
            visited.add(off)
            try:
                x=self.xref_at(off); d=kv(x['trailer']); entries={e['object_number']:e for e in x['entries']}; hybrid=None
                sup=d.get('XRefStm')
                if x['kind']=='classic' and sup and sup['kind']!='null':
                    try:
                        hybrid=self.xref_at(nonnegative(sup,'/XRefStm'))
                        if hybrid['kind']!='stream': raise ParseError('hybrid supplement is not a stream')
                        entries.update({e['object_number']:e for e in hybrid['entries']})
                    except ParseError as exc: self.failure('invalid_hybrid_supplement',sup['source'],exc); hybrid=None
                r={'kind':'hybrid' if hybrid else x['kind'],'xref_offset':off,'origin':'declared','tail':tail if tail and tail['xref_offset']==off else None,'physical_revision':None,'trailer':x['trailer'],'trailer_view':{'dictionary':x['trailer']['source'],'raw_dictionary':x['trailer'],'size':integer(d.get('Size')),'root':ref(d.get('Root')),'root_value':d.get('Root'),'info':d.get('Info'),'encrypt':d.get('Encrypt'),'id':d.get('ID'),'prev':integer(d.get('Prev')),'xref_stm':integer(d.get('XRefStm')),'parameters':projection('trailer',d)},'primary_index':x,'supplemental_index':hybrid,'entry_count':len(entries),'classic_index_span':x['source'] if x['kind']=='classic' else None,'stream_index_span':hybrid['source'] if hybrid else x['source'] if x['kind']=='stream' else None,'effective_local_entries':list(entries.values())}
                revisions.append(r)
                p=d.get('Prev'); off=nonnegative(p,'/Prev') if p and p['kind']!='null' else None; tail=None
                if off is not None:
                    for i in range(len(candidates)-1,-1,-1):
                        m=candidates[i]
                        if len(m[1])<=20 and int(m[1])==off:
                            try: tail=self.resolve_tail(m); self.tail_candidates[i]['status']='validated_target'; break
                            except ParseError: pass
            except ParseError as exc: self.failure('xref_chain_error',None,exc); break
        revisions.reverse()
        last=0
        for i,r in enumerate(revisions):
            r['revision_id']=i
            if r['tail'] and r['tail']['end']>=last:
                r['physical_revision']=span(last,r['tail']['end']); last=r['tail']['end']
        if any(r['physical_revision'] is None for r in revisions):
            # Linearized files may not have one physical EOF per xref section.
            for r in revisions: r['physical_revision']=None
        return revisions,newest

    def typed_views(self,objects,index,trail):
        views={k:[] for k in VIEW_KEYS if k not in ('trailer','predictor','ccitt','dct','jbig2','crypt','xref_stream','object_stream','crypt_filter')}
        sensitive=[]; catalog=None; content_offsets=set(); form_roots=set(); annot_roots=set(); field_roots=set(); param_roots=set()
        def add_refs(v, target):
            if ref(v): target.add(ref(v))
            elif v and v['kind']=='array':
                for item in v['items']: add_refs(item,target)
        for obj in objects:
            d=kv(obj['value']); t=scalar(d.get('Type')); sub=scalar(d.get('Subtype'))
            if t=='Page':
                add_refs(d.get('Contents'),content_offsets); add_refs(d.get('Annots'),annot_roots)
            if t=='Catalog': add_refs(d.get('AcroForm'),form_roots)
            if t=='EmbeddedFile': add_refs(d.get('Params'),param_roots)
            if (obj['id']['object_number'],obj['id']['generation']) in form_roots or 'Fields' in d: add_refs(d.get('Fields'),field_roots)
        # Field-tree context, including children that inherit /FT.
        field_types={}; queue=[(rid,None) for rid in field_roots]; visited=set()
        while queue and len(visited)<MAX_ENTRIES:
            rid,ft=queue.pop()
            if rid in visited: continue
            visited.add(rid)
            try:
                o=self.resolve({'kind':'indirect_ref','object_number':rid[0],'generation':rid[1]},index); d=kv(o['value']); ft=scalar(d.get('FT'),ft); field_types[rid]=ft
                kids=set(); add_refs(d.get('Kids'),kids); queue.extend((k,ft) for k in kids)
            except ParseError: pass
        enc_ref=ref(trail.get('Encrypt')); root_ref=ref(trail.get('Root')); info_ref=ref(trail.get('Info'))
        action_names=set('GoTo GoToR GoToE Launch Thread URI Sound Movie Hide Named SubmitForm ResetForm ImportData JavaScript SetOCGState Rendition Trans GoTo3DView RichMediaExecute GoToDp'.split())
        sensitive_keys=set('OpenAction AA JS JavaScript Launch URI XFA RichMedia RichMediaContent EmbeddedFiles EF AF SubmitForm ImportData GoToR GoToE'.split())
        def walk(v,obj,depth=0,path=''):
            nonlocal catalog
            if v['kind']=='array':
                for i,item in enumerate(v['items']): walk(item,obj,depth+1,f'{path}/{i}')
                return
            if v['kind']!='dictionary': return
            d=kv(v); t=scalar(d.get('Type')); sub=scalar(d.get('Subtype')); ft=scalar(d.get('FT')); action=scalar(d.get('S')); top=depth==0; rid=(obj['id']['object_number'],obj['id']['generation']); kinds=[]
            if t=='Catalog' or top and rid==root_ref: kinds.append('catalog')
            if top and rid==info_ref or path=='/Info': kinds.append('document_info')
            if t=='Pages': kinds.append('page_tree')
            if t=='Page': kinds.append('page')
            if sub=='Image' and (t=='XObject' or top and 'stream' in obj): kinds.append('image')
            if sub=='Form' and (t=='XObject' or top and 'stream' in obj): kinds.append('form_xobject')
            if t=='Font': kinds.append('font')
            if t=='FontDescriptor' or 'FontName' in d and 'Flags' in d: kinds.append('font_descriptor')
            if 'FunctionType' in d: kinds.append('function')
            if t=='Filespec' or 'EF' in d: kinds.append('filespec')
            if t=='EmbeddedFile': kinds.append('embedded_file')
            if (top and rid in param_roots) or path.endswith('/Params') and scalar(kv(obj['value']).get('Type'))=='EmbeddedFile': kinds.append('embedded_file_params')
            if t=='Annot' or top and rid in annot_roots or 'Rect' in d and sub is not None: kinds.append('annotation')
            if ft is not None or top and rid in field_types or 'Ff' in d: kinds.append('field')
            if (top and rid in form_roots) or path.endswith('/AcroForm') or 'Fields' in d: kinds.append('acroform')
            if t=='Action' or action in action_names: kinds.append('action')
            if t in ('Sig','DocTimeStamp') or 'ByteRange' in d and 'Contents' in d: kinds.append('signature')
            if top and rid==enc_ref or path=='/Encrypt': kinds.append('encryption')
            if 'Linearized' in d: kinds.append('linearization')
            for kind in kinds:
                row={'object_id':obj['id'],'source':v['source'],'path':path,'parameters':projection(kind,d),'parameter_status':{},'resolved_parameters':{}}
                # Keep raw entries; resolve single references only for named fields.
                for k,x in row['parameters'].items():
                    status='absent' if x is None else 'explicit_null' if x['kind']=='null' else 'present'
                    if ref(x):
                        try: row['resolved_parameters'][k]=self.deref_value(x,index); status='reference_resolved'
                        except ParseError: status='reference_unresolved'
                    row['parameter_status'][k]=status
                resolved={**d,**row['resolved_parameters']}
                row['resolved_parameters']={k:({'kind':x['kind'],'source':x['source'],'reference':d[k]} if x['kind'] in ('dictionary','array') else x) for k,x in row['resolved_parameters'].items()}
                if kind in TEXT_KEYS or kind in DATE_KEYS:
                    row['text_fields']={}; row['date_fields']={}
                    for k in TEXT_KEYS.get(kind,()):
                        if k in resolved and resolved[k]['kind']!='null':
                            row['text_fields'][k]={'status':'encrypted_or_unavailable'} if self.encrypted else text_string(resolved[k]) or {'status':'wrong_type'}
                    for k in DATE_KEYS.get(kind,()):
                        if k in resolved and resolved[k]['kind']!='null':
                            row['date_fields'][k]={'status':'encrypted_or_unavailable'} if self.encrypted else pdf_date(resolved[k]) or {'status':'wrong_type'}
                if top and 'stream' in obj: row['stream_source']=obj['stream']['raw_data']
                # Numeric and boolean views explicitly distinguish invalid and absent.
                required={'catalog':('Pages',),'page_tree':('Kids','Count'),'page':('Parent',),'image':('Width','Height'),'form_xobject':('BBox',),'function':('FunctionType','Domain'),'annotation':('Subtype','Rect'),'acroform':('Fields',),'action':('S',),'linearization':('Linearized','L','H','O','E','N','T')}
                numeric={'page_tree':('Count',),'image':('Width','Height','BitsPerComponent'),'function':('FunctionType','BitsPerSample','Order'),'font_descriptor':('Flags',),'annotation':('F',),'field':('Ff',),'acroform':('SigFlags',),'encryption':('V','R','Length','P'),'linearization':('L','O','E','N','T','P'),'embedded_file_params':('Size',)}
                booleans={'image':('ImageMask','Interpolate'),'encryption':('EncryptMetadata',),'acroform':('NeedAppearances',)}
                for k in required.get(kind,()):
                    if k not in d or d[k]['kind']=='null': row['parameter_status'][k]='missing_required'; self.note('missing_required_view_parameter',v['source'],f'{kind}/{k}')
                for k in numeric.get(kind,())+booleans.get(kind,()):
                    x=resolved.get(k)
                    expected='boolean' if k in booleans.get(kind,()) else 'integer'
                    if x and x['kind'] not in ('null',expected,'indirect_ref'):
                        row['parameter_status'][k]='invalid_type'; self.note('invalid_view_parameter_type',x['source'],f'{kind}/{k}: expected {expected}')
                    elif x and expected=='integer' and x['kind']=='integer' and (k!='P' or kind!='encryption') and x['value']<0:
                        row['parameter_status'][k]='invalid_negative'; self.note('negative_view_parameter',x['source'],f'{kind}/{k}')

                if kind=='catalog' and top and rid==root_ref: catalog=d
                if kind=='page':
                    inherited={}; chain=[]; p=d; seen=set()
                    while True:
                        for k in ('Resources','MediaBox','CropBox','Rotate'):
                            if k not in inherited and k in p and p[k]['kind']!='null': inherited[k]=p[k]
                        parent=ref(p.get('Parent'))
                        if parent is None or parent in seen or len(seen)>=MAX_DEPTH: break
                        seen.add(parent); chain.append(list(parent))
                        try: p=kv(self.resolve(p['Parent'],index)['value'])
                        except ParseError as exc: self.note('page_inheritance_error',v['source'],str(exc)); break
                    row.update(inherited_values=inherited,parent_chain=chain,defaults={'Rotate':scalar(inherited.get('Rotate'),0),'UserUnit':scalar(d.get('UserUnit'),1)})
                if kind=='image': row['defaults']=defaults(resolved,ImageMask=False,Interpolate=False)
                if kind=='form_xobject': row['defaults']={'FormType':scalar(d.get('FormType'),1),'Matrix':d.get('Matrix') or [1,0,0,1,0,0]}
                if kind=='annotation': row['flags']=flag_view(integer(resolved.get('F')) if resolved.get('F') and resolved['F']['kind']!='null' else 0,ANNOT)
                if kind=='font_descriptor': row['flags']=flag_view(integer(resolved.get('Flags')),FONT)
                if kind=='field':
                    ftype=scalar(resolved.get('FT')) or field_types.get(rid); flags=integer(resolved.get('Ff')); parent=d.get('Parent'); seen=set()
                    while flags is None and ref(parent) and ref(parent) not in seen and len(seen)<MAX_DEPTH:
                        seen.add(ref(parent))
                        try: pd=kv(self.resolve(parent,index)['value']); flags=integer(pd.get('Ff')); ftype=ftype or scalar(pd.get('FT')); parent=pd.get('Parent')
                        except ParseError: break
                    row.update(effective_field_type=ftype,flags=flag_view(flags if flags is not None else (None if row['parameter_status'].get('Ff') in ('invalid_type','reference_unresolved') else 0),FIELD|FIELD_TYPES.get(ftype,{})))
                if kind=='acroform': row['flags']=flag_view(integer(resolved.get('SigFlags')) if resolved.get('SigFlags') and resolved['SigFlags']['kind']!='null' else 0,{1:'signatures_exist',2:'append_only'})
                if kind=='action': row['action_subtype']=action; row['raw_dictionary_source']=v['source']; row['action_parameters']=v
                if kind=='signature':
                    vals=[integer(x) for x in array(d.get('ByteRange'))]; ranges=[]; valid=bool(vals) and len(vals)%2==0 and all(x is not None and x>=0 for x in vals); last=0
                    if valid:
                        for a,n in zip(vals[::2],vals[1::2]):
                            if a<last or a+n>len(self.data): valid=False
                            ranges.append({'offset':a,'length':n}); last=a+n
                    cv=d.get('Contents'); cs=cv['source'] if cv and cv['kind'] in ('hex_string','literal_string') else None; raw=as_bytes(cv)
                    row.update(byte_ranges=ranges,range_count=len(ranges),raw_byte_range=d.get('ByteRange'),range_bounds_and_order_valid=valid,contents_token=cs,decoded_contents=bytes_value(raw) if raw is not None else None,cryptographic_verification='not_performed')
                    if valid:
                        row['signed_extent_end']=last; row['subsequent_bytes']=len(self.data)-last
                        if len(ranges)==2 and cs and cs['buffer_id']=='file': row['exact_contents_gap']=(ranges[0]['offset']==0 and ranges[0]['length']==cs['offset'] and ranges[1]['offset']==cs['offset']+cs['length'])
                        h=hashlib.sha256()
                        for r in ranges: h.update(self.data[r['offset']:r['offset']+r['length']])
                        row['covered_bytes_sha256']=h.hexdigest()
                    if raw:
                        b=raw[0]; der={'class':b>>6,'constructed':bool(b&32),'tag_number_initial':b&31}; p=1
                        if b&31==31:
                            tag=0
                            while p<len(raw) and p<16:
                                x=raw[p]; p+=1; tag=tag*128+(x&127)
                                if x<128: der['tag_number']=tag; break
                        if p<len(raw):
                            x=raw[p]; p+=1; der['length_initial']=x
                            if x<128: der['content_length']=x
                            elif 0<(x&127)<=8 and p+(x&127)<=len(raw): der['content_length']=int.from_bytes(raw[p:p+(x&127)],'big'); p+=x&127
                            if 'content_length' in der: der['tlv_fits']=p+der['content_length']<=len(raw)
                        row['asn1_initial_tlv']=der
                if kind=='encryption':
                    p=integer(resolved.get('P')); r=integer(resolved.get('R')); row['permissions']=flag_view(p,PERM); row['defaults']=defaults(d,EncryptMetadata=True,StmF='Identity',StrF='Identity',EFF=scalar(d.get('StmF'),'Identity'))
                    if p is not None: row['permission_reserved_bits_valid']=not bool(p&3) and (p & (0xffffffc0 if r==2 else 0xfffff0c0))==(0xffffffc0 if r==2 else 0xfffff0c0)
                    row['password_entries']={}
                    for k in ('O','U','OE','UE','Perms'):
                        b=as_bytes(d.get(k))
                        if b is not None:
                            expected=(48 if r in (5,6) else 32) if k in ('O','U') else 16 if k=='Perms' else 32
                            item={'decoded_length':len(b),'expected_length':expected if r in (2,3,4,5,6) else None,'length_valid':len(b)==expected if r in (2,3,4,5,6) else None}
                            if k in ('O','U') and r in (5,6) and len(b)==48: item.update(hash=b[:32].hex(),validation_salt=b[32:40].hex(),key_salt=b[40:48].hex())
                            row['password_entries'][k]=item
                    row['crypt_filters']=[]
                    for k,x in kv(resolved.get('CF')).items():
                        cf=x
                        try: cf=self.deref_value(x,index)
                        except ParseError: pass
                        cd=kv(cf); row['crypt_filters'].append({'name':k,'raw_value':x,'status':'parsed' if cf['kind']=='dictionary' else 'invalid_or_unresolved','parameters':projection('crypt_filter',cd),'defaults':defaults(cd,CFM='None',AuthEvent='DocOpen'),'length_bytes':integer(cd.get('Length'))})
                    row['length_bits']=integer(resolved.get('Length')); row['decrypted_perms']={'status':'not_decrypted','p_le':None,'reserved_ff':None,'metadata':None,'marker_adb':None,'random':None}; row['aes_wire_fields']={'status':'see active stream encryption_envelope where attributable','cbc_iv':None,'gcm_iv':None,'gcm_tag':None}
                if kind=='linearization':
                    row['length_matches_file']=integer(d.get('L'))==len(self.data); h=[integer(x) for x in array(d.get('H'))]; row['hint_objects']=[{'offset':a,'length':n,'within_file':a>=0 and n>=0 and a+n<=len(self.data)} for a,n in zip(h[::2],h[1::2]) if a is not None and n is not None]; row['first_page_number']=integer(d.get('P'),0)
                    row['primary_hint_object']=row['hint_objects'][0] if row['hint_objects'] else None; row['overflow_hint_object']=row['hint_objects'][1] if len(row['hint_objects'])>1 else None
                    if len(h) not in (2,4) or len(row['hint_objects'])*2!=len(h): self.failure('invalid_linearization_hint_pairs',v['source'],'/H must contain two or four valid integers')
                    if row['hint_objects'] and row['hint_objects'][0]['within_file']:
                        try:
                            ho=self.object_at(row['hint_objects'][0]['offset'],index); b,bid=self.decode(ho,index); hd=kv(ho['value']); shared=integer(hd.get('S'))
                            if len(row['hint_objects'])>1:
                                overflow=row['hint_objects'][1]
                                if not overflow['within_file']: raise ParseError('overflow hint outside file')
                                oo=self.object_at(overflow['offset'],index); ob,oid=self.decode(oo,index)
                                source=[span(0,len(b),bid),span(0,len(ob),oid)]
                                b=bytes(b)+bytes(ob); bounded(b); bid=f'hints:{ho["physical_offset"]}:combined'; self.register(bid,b,source,'combined_hint_stream')
                            row['hint_stream_dictionary']=ho['value']
                            def fields(at,names,widths):
                                if at<0 or at+sum(widths)>len(b): raise ParseError('truncated hint header')
                                out={'source':span(at,at+sum(widths),bid)}
                                for name,w in zip(names.split(),widths): out[name]=int.from_bytes(b[at:at+w],'big'); at+=w
                                return out
                            row['page_hint_header']=fields(0,'least_objects first_page_location object_count_delta_bits least_page_length page_length_delta_bits least_content_offset content_offset_delta_bits least_content_length content_length_delta_bits shared_count_bits shared_id_bits shared_numerator_bits shared_denominator',[4,4,2,4,2,4,2,4,2,2,2,2,2])
                            if shared is not None:
                                row['shared_hint_header']=fields(shared,'first_shared_object first_shared_location first_page_group_count total_group_count group_object_count_bits least_group_length group_length_delta_bits',[4,4,4,4,2,4,2])
                                offsets={k:integer(hd.get(k)) for k in ('O','T','A','E','V','I','C','L') if k in hd}
                                row['optional_hint_offsets']=offsets
                                outline=offsets.get('O')
                                if outline is not None: row['generic_hint_headers']={'O':fields(outline,'first_object first_object_offset object_count group_length',[4,4,4,4])}
                                shared_end=min([len(b)]+[x for x in offsets.values() if x is not None and x>shared])
                                row['hint_groups']=parse_hint_groups(b,row['page_hint_header'],row['shared_hint_header'],integer(d.get('N'),0),shared,shared_end)
                            else: raise ParseError('shared hint table offset missing')
                        except (ParseError,KeyError) as exc: row['hint_header_error']=str(exc); self.failure('hint_parse_incomplete',v['source'],exc)
                views[kind].append(row)
            for e in v['entries']:
                k=e['decoded_name']; x=e['value']
                if k in sensitive_keys or k=='S' and action in action_names:
                    sensitive.append({'object_id':obj['id'],'source':e['raw_name'],'path':path+'/'+k,'value_kind':x['kind'],'name_value':scalar(x),'interpretation':'structural indicator, not a malware verdict'})
                walk(x,obj,depth+1,path+'/'+k.replace('~','~0').replace('/','~1'))
        for o in objects: walk(o['value'],o)
        # Direct catalog /Encrypt is a trailer dictionary, not an ordinary object.
        if trail.get('Info') and trail['Info']['kind']=='dictionary':
            walk(trail['Info'],{'id':{'object_number':None,'generation':None}},1,'/Info')
        if trail.get('Encrypt') and trail['Encrypt']['kind']=='dictionary':
            walk(trail['Encrypt'],{'id':{'object_number':None,'generation':None}},1,'/Encrypt')
        for obj in objects:
            d=kv(obj['value']); rid=(obj['id']['object_number'],obj['id']['generation']); sub=scalar(d.get('Subtype'))
            if rid in content_offsets or sub=='Form': self.content(obj,index)
            # Type3 CharProcs are not traversed as executable programs.
        return views,sensitive,catalog

    def content(self,obj,index):
        if 'stream' not in obj: return
        if 'content' in obj: return
        try: buf,bid=self.decode(obj,index)
        except ParseError: return
        l=Lexer(buf,self,buffer_id=bid); operands=[]; operations=[]; images=[]; start=None
        try:
            while True:
                l.skip()
                if l.p>=l.end: break
                a=l.p; c=buf[a]
                if c in b'/[<(' or c in b'+-.0123456789' or any(l.match(w) for w in (b'true',b'false',b'null')):
                    operands.append(l.value(refs=False)); continue
                w=l.word(); token=l.loc(a)
                if w==b'BI':
                    entries=[]; begin=l.p
                    while True:
                        l.skip()
                        if l.match(b'ID'): break
                        k=l.value(refs=False)
                        if k['kind']!='name': raise ParseError('inline image key is not name')
                        entries.append({'decoded_name':k['value'],'decoded_name_hex':k['decoded_bytes']['hex'],'decoded_name_display':k['display'],'raw_name_hex':k['raw_hex'],'raw_name':k['source'],'value':l.value(refs=False)})
                    ds=l.loc(begin); idsp=l.expect(b'ID'); a=l.p
                    if l.p>=l.end or buf[l.p] not in WS: raise ParseError('inline ID separator missing')
                    l.p+=1; sep=l.loc(a); start=l.p; d={e['decoded_name']:e['value'] for e in entries}; f=d.get('F',d.get('Filter'))
                    im={'bi':token,'dictionary_tokens':ds,'dictionary':{'kind':'dictionary','source':ds,'entries':entries},'id':idsp,'id_separator':sep,'raw_image_bytes':None,'ei':None,'extent_origin':'unknown'}; images.append(im)
                    if f is not None and f['kind']!='null': raise Unsupported('filtered inline image extent not implemented; content parsing stops here')
                    width=integer(d.get('W',d.get('Width'))); height=integer(d.get('H',d.get('Height'))); mask=scalar(d.get('IM',d.get('ImageMask')),False); bits=1 if mask else integer(d.get('BPC',d.get('BitsPerComponent'))); cs=scalar(d.get('CS',d.get('ColorSpace'))); comps=1 if mask else {'G':1,'DeviceGray':1,'RGB':3,'DeviceRGB':3,'CMYK':4,'DeviceCMYK':4}.get(cs)
                    if not width or not height or width<0 or height<0 or bits not in (1,2,4,8,16) or comps is None: raise Unsupported('inline image geometry/color space unresolved')
                    end=start+((width*bits*comps+7)//8)*height
                    if end>len(buf): raise ParseError('inline image exceeds content buffer')
                    l.p=end
                    if l.p>=l.end or buf[l.p] not in WS: raise ParseError('inline image EI separator missing')
                    l.skip(); ei=l.expect(b'EI'); im.update(raw_image_bytes=span(start,end,bid),ei=ei,extent_origin='declared',raw_digest=digest(buf[start:end])); start=None
                else:
                    operations.append({'operator':w.decode('latin1'),'operator_display':display_text(w.decode('latin1')),'operator_raw_hex':w.hex(),'operator_token':token,'operands':operands,'operand_count':len(operands)}); operands=[]
                if len(operations)>MAX_NODES: raise ParseError('content operation limit exceeded')
            if operands: self.note('content_dangling_operands',span(l.p,l.p,bid))
            status='parsed'
        except ParseError as exc:
            status='partial'; self.failure('content_parse_incomplete',span(l.p,l.p,bid),exc)
        obj['content']={'status':status,'buffer_id':bid,'operations':operations,'inline_images':images,'unparsed_suffix':span(start if start is not None else l.p,len(buf),bid) if status=='partial' else None}

    def encryption_envelopes(self, objects, index, trail):
        """Extract opaque AES stream wrappers, not plaintext or authenticity.
        Conservative: active streams, direct unambiguous Standard CF selection only.
        Signature strings, historical objects, external data and nonstandard handlers
        are deliberately excluded rather than assigned an incorrect cipher.
        """
        if not self.encrypted: return
        try: enc=kv(self.deref_value(trail.get('Encrypt'),index))
        except ParseError: return
        if scalar(enc.get('Filter'))!='Standard' or integer(enc.get('V')) not in (4,5): return
        cf=kv(enc.get('CF'))
        for obj in objects:
            if 'stream' not in obj: continue
            stream=obj['stream']; d=kv(obj['value']); typ=scalar(d.get('Type'))
            if typ=='XRef' or typ=='Metadata' and scalar(enc.get('EncryptMetadata'),True) is False or d.get('F') and d['F']['kind']!='null': continue
            if any(k in d for k in ('Linearized','S')): # Possible hint streams; do not attribute.
                continue
            selected=scalar(enc.get('EFF'),scalar(enc.get('StmF'),'Identity')) if typ=='EmbeddedFile' else scalar(enc.get('StmF'),'Identity')
            filters=d.get('Filter'); names=array(filters) if filters and filters['kind']=='array' else [filters] if filters and filters['kind']!='null' else []
            if any(f['kind']!='name' for f in names): continue
            if any(scalar(f)=='Crypt' for f in names):
                if scalar(names[0])!='Crypt' or sum(scalar(f)=='Crypt' for f in names)!=1: continue
                parms=d.get('DecodeParms'); parms=array(parms)[0] if array(parms) else parms
                if parms and parms['kind'] not in ('dictionary','null'): continue
                selected=scalar(kv(parms).get('Name'),'Identity')
            if selected=='Identity': continue
            config=kv(cf.get(selected)); method=scalar(config.get('CFM'))
            if method not in ('AESV2','AESV3','AESV4'): continue
            raw=stream['raw_data']; a=raw['offset']; n=raw['length']; b=a+n
            row={'status':'ciphertext_envelope_only','crypt_filter':selected,'cfm':method,'authentication_verified':False,'plaintext_available':False}
            if method in ('AESV2','AESV3'):
                row['length_shape_valid']=n>=32 and (n-16)%16==0
                if n>=16: row['cbc_iv']={'source':span(a,a+16),'hex':self.data[a:a+16].hex()}; row['ciphertext']=span(a+16,b)
            else:
                row['length_shape_valid']=n>=28
                if n>=28: row['gcm_iv']={'source':span(a,a+12),'hex':self.data[a:a+12].hex()}; row['ciphertext']=span(a+12,b-16); row['gcm_tag']={'source':span(b-16,b),'hex':self.data[b-16:b].hex()}
            stream['encryption_envelope']=row

    def analyze(self):
        data=self.data; m=re.search(rb'%PDF-([0-9])\.([0-9])',data[:1024]); header=None; binary=None; pre=None
        if m:
            a,b=m.span(); header={'source':span(a,b),'magic_hex':data[a:a+5].hex(),'major_ascii':data[a+5],'dot':data[a+6],'minor_ascii':data[a+7],'header_major':int(m[1]),'header_minor':int(m[2]),'version':f'{m[1].decode()}.{m[2].decode()}','raw_hex':m[0].hex()}
            if a: pre=span(0,a); self.note('nonconforming_header_preamble',pre)
            e=b
            if data[b:b+2]==b'\r\n': e+=2
            elif data[b:b+1] in (b'\r',b'\n'): e+=1
            else: self.note('header_eol_missing',span(b,b))
            header['eol']=span(b,e) if e>b else None
            if data[e:e+1]==b'%':
                end=e+1
                while end<len(data) and data[end] not in b'\r\n': end+=1
                raw=data[e+1:end]; prefix=0
                for c in raw:
                    if c<128: break
                    prefix+=1
                binary={'source':span(e,end),'raw_hex':data[e:end].hex() if end-e<=MAX_TOKEN else None,'digest':digest(data[e:end]),'high_octet_count':sum(c>=128 for c in raw),'initial_high_octet_count':prefix,'marker_valid':prefix>=4}
            if header['version'] not in [f'1.{i}' for i in range(8)]+['2.0']: self.note('unknown_header_version',header['source'])
        else: self.failure('header_not_found',None,'no PDF header in first 1024 bytes')
        revisions,tail=self.revisions(); index={}; trail={}; history=[]; active_objects=[]
        # Conservative encryption policy: no encrypted historical stream is decoded.
        self.encrypted=any(kv(r['trailer']).get('Encrypt',{}).get('kind') not in (None,'null') for r in revisions)
        if self.encrypted: self.failure('encrypted_content_not_decrypted',None,'structural extraction only; encrypted strings and streams may be unavailable')
        for r in revisions:
            index.update({e['object_number']:e for e in r['effective_local_entries']}); trail.update(kv(r['trailer']))
            trail={k:v for k,v in trail.items() if v['kind']!='null'}
            for e in r['effective_local_entries']:
                if e['type'] not in (1,2): continue
                n=e['object_number']; g=e['field3'] if e['type']==1 else 0
                try:
                    o=self.resolve({'kind':'indirect_ref','object_number':n,'generation':g},index)
                    history.append({'revision_id':r['revision_id'],'object_number':n,'generation':g,'physical_offset':o.get('physical_offset'),'container_offset':o.get('container_offset'),'member_index':o.get('member_index')})
                except ParseError as exc: self.failure('object_resolution_failed',e['source'],exc)
        self.current=index
        declared_size=integer(trail.get('Size'))
        if declared_size is None or declared_size<1 or (index and max(index)>=declared_size): self.note('invalid_effective_trailer_size',trail.get('Size',{}).get('source'),declared_size)
        for n,e in index.items():
            if e['type'] not in (1,2): continue
            try:
                o=self.resolve({'kind':'indirect_ref','object_number':n,'generation':e['field3'] if e['type']==1 else 0},index); active_objects.append(o)
            except ParseError as exc: self.failure('effective_object_resolution_failed',e['source'],exc)
        active_ids={id(o) for o in active_objects}
        for o in list(self.objects.values()):
            if 'stream' not in o: continue
            d=kv(o['value']); typ=scalar(d.get('Type'))
            # For historical stream filter references, current map may not be the historical map.
            # Decode direct filters only unless this object is active.
            current=index if id(o) in active_ids else None
            try:
                if typ=='ObjStm': self.object_members(o,current)
                else: self.decode(o,current,xref=o['physical_offset'] in self.indexes and typ=='XRef')
            except ParseError as exc:
                self.partial=True; self.note('stream_decode_incomplete',o['stream']['raw_data'],str(exc))
        views,sensitive,catalog=self.typed_views(active_objects,index,trail)
        self.encryption_envelopes(active_objects,index,trail)
        unresolved=[]
        def check_refs(v):
            if v['kind']=='indirect_ref':
                n,g=ref(v); e=index.get(n)
                if e is None or not (e['type']==1 and e['field3']==g or e['type']==2 and g==0):
                    if len(unresolved)<MAX_DIAGNOSTICS: unresolved.append({'source':v['source'],'object_number':n,'generation':g,'reason':'undefined, free, unsupported, or generation mismatch'})
            elif v['kind']=='dictionary':
                for item in v['entries']: check_refs(item['value'])
            elif v['kind']=='array':
                for item in v['items']: check_refs(item)
        for o in active_objects: check_refs(o['value'])
        for v in trail.values(): check_refs(v)
        if unresolved: self.note('unresolved_effective_references',None,len(unresolved))
        # Preserve inactive objects and separately collect context-free historical indicators.
        active_ids={id(o) for o in active_objects}; historical=[]
        for o in list(self.objects.values())+[m for members in self.member_cache.values() for m in members]:
            if id(o) not in active_ids: historical.append(o)
        historical_sensitive=[]
        def scan_historical(v,obj,path=''):
            if v['kind']=='array':
                for i,item in enumerate(v['items']): scan_historical(item,obj,f'{path}/{i}')
            elif v['kind']=='dictionary':
                for e in v['entries']:
                    key=e['decoded_name']; item=e['value']; here=path+'/'+key.replace('~','~0').replace('/','~1')
                    if key in ('OpenAction','AA','JS','JavaScript','Launch','URI','XFA','RichMedia','RichMediaContent','EmbeddedFiles','EF','AF','SubmitForm','ImportData','GoToR','GoToE') or key=='S' and scalar(item) in ('JavaScript','Launch','URI','GoToR','GoToE','SubmitForm','ImportData','Rendition','RichMediaExecute'):
                        historical_sensitive.append({'object_id':obj['id'],'physical_offset':obj.get('physical_offset'),'container_offset':obj.get('container_offset'),'source':e['raw_name'],'path':here,'name_value':scalar(item),'interpretation':'historical or inactive structural indicator, not a malware verdict'})
                    scan_historical(item,obj,here)
        for o in historical: scan_historical(o['value'],o)
        # Non-active object dictionaries remain available in full; typed view context is active only.
        eff=header['version'] if header else None
        if catalog:
            version=scalar(catalog.get('Version'))
            if isinstance(version,str) and re.fullmatch(r'[12]\.[0-9]',version): eff=max(eff or version,version)
        elif revisions: self.failure('effective_catalog_unresolved',None,'trailer Root missing or unresolved')
        # Unclassified physical regions: no regex-based carving inside opaque data.
        covered=[]
        if header:
            covered.append(header['source']);
            if header['eol']: covered.append(header['eol'])
        if binary: covered.append(binary['source'])
        prior=None
        for o in sorted(self.objects.values(),key=lambda x:x['physical_offset']):
            if prior and o['whole']['offset']<prior['offset']+prior['length']:
                self.failure('overlapping_indirect_objects',o['whole'],prior)
            if prior is None or o['whole']['offset']+o['whole']['length']>prior['offset']+prior['length']: prior=o['whole']
            covered.append(o['whole'])
        for x in self.indexes.values(): covered.append(x['source'])
        for r in revisions:
            t=r['tail']
            if t: covered.append(span(t['startxref_keyword']['offset'],t['end']))
        gaps=[]; last=0
        for s in sorted(covered,key=lambda x:x['offset']):
            a=s['offset']; b=a+s['length']
            if a>last:
                g=data[last:a]; gaps.append({'source':span(last,a),'classification':'whitespace' if not g.strip(WS) else 'unclassified','digest':digest(g)})
            last=max(last,b)
        if last<len(data): gaps.append({'source':span(last,len(data)),'classification':'whitespace' if not data[last:].strip(WS) else 'unclassified','digest':digest(data[last:])})
        if len(self.notes)>=MAX_DIAGNOSTICS: self.partial=True
        report={'schema_version':'2.0','header_reference':'pdf_file_format_v2.h revision 2','analysis_status':'partial' if self.partial else 'extracted','resource_limits':{'file_bytes':MAX_FILE,'decoded_bytes_per_stage':MAX_DECODED,'total_decoded_bytes':MAX_TOTAL_DECODED,'xref_entries':MAX_ENTRIES,'value_nodes':MAX_NODES,'nesting_depth':MAX_DEPTH,'revisions':MAX_REVISIONS,'filters':MAX_FILTERS,'diagnostics':MAX_DIAGNOSTICS},'file':{'file_length':len(data),'hashes':digest(data),'header':header,'binary_comment':binary,'preamble':pre,'effective_version':eff,'effective_major':int(eff[0]) if eff else None,'effective_minor':int(eff[2]) if eff else None,'header_major':header['header_major'] if header else None,'header_minor':header['header_minor'] if header else None,'reader_offset_base':None,'xref_recovered':False,'trailing_data':span(tail['end'],len(data)) if tail and tail['end']<len(data) else None,'revision_count':len(revisions),'object_count':len(self.objects),'compressed_object_count':sum(map(len,self.member_cache.values())),'encrypted':self.encrypted},'revision_policy':'follow declared Prev; newer entries override older including free; hybrid supplemental overrides classic; no offset repair','tail_candidates':self.tail_candidates,'revisions':revisions,'effective_trailer':trail,'unresolved_references':unresolved,'effective_xref':list(index.values()),'object_history':history,'objects':sorted(self.objects.values(),key=lambda o:o['physical_offset']),'effective_objects':[{'id':o['id'],'physical_offset':o.get('physical_offset'),'container_offset':o.get('container_offset'),'member_index':o.get('member_index')} for o in active_objects],'historical_or_non_active_objects':[{'id':o['id'],'physical_offset':o.get('physical_offset'),'container_offset':o.get('container_offset'),'member_index':o.get('member_index')} for o in historical],'typed_views':views,'security_indicators':sensitive,'historical_security_indicators':historical_sensitive,'decoded_buffers':list(self.buffers.values()),'comments':list(self.comments.values()),'unclassified_physical_regions':gaps,'diagnostics':self.notes,'coverage_status':{'wire_crypto':'opaque stream AES envelopes where attributable; no decryption','specialized_codecs':'envelope_only_or_unsupported','dictionary_fields':'raw entries retained; typed projections where recognized','physical_recovery':'not_implemented','conformance_validation':'not_exhaustive'},'limitations':['No password/decryption, CMS trust validation or extension MAC verification. AES envelope extraction is limited to attributable active streams; encrypted strings are not attributed.','Image codec envelopes only (JPEG prefix segments, JP2 top-level boxes); no image rendering, CCITT/JBIG2/JPX/DCT/Brotli decoding. No full DEFLATE tree/block walk.','Primary/shared hint arrays and outline generic hint header supported; other optional hint table formats, embedded font/CMap/ICC/XML/function bitstream interpretation, and external payload parsing are not implemented.','No repaired xref or heuristic orphan-object carving; unclassified gaps are reported. A validated target does not prove a tail candidate was outside an opaque stream.','Typed views are best-effort active-document projections; all parsed historical dictionaries remain raw typed trees. No exhaustive DOM/schema, content operator arity, reachability or profile validation.','Filtered inline images and unresolved color-space inline images stop content parsing; page content arrays are analyzed per stream, not as a combined stream.','Physical objects are cached by offset; changed indirect Length or filter parameters are rejected rather than silently reusing incompatible data. Historical filters with indirect parameters may remain undecoded.','Schema-designated text fields use PDFDocEncoding or strict BOM decoding; all other strings remain lexical bytes. No encrypted strings are interpreted as plaintext. Raw dictionary values retain source spans and duplicate entries; projection uses last occurrence.','Decoded payload bytes omitted by default; --include-streams stores base64. Limits are local policy, not PDF specification maxima.']}
        return report


# Compact schema 3.0 is a lossless storage representation of full schema 2.0.
# Array indices in xref_records, objects, shared_values and buffer_map are
# zero-based identifiers. They are report-local, not PDF object numbers.
# Use expand_compact_report(json.load(...)) to reconstruct the full schema.
# No parser limits, parsing behavior or security-analysis decisions change.


def _lexical_value(v):
    """Recognize complete parsed values, not abbreviated resolution views."""
    kind=v.get('kind')
    if not isinstance(v.get('source'),dict): return False
    if kind=='dictionary': return 'entries' in v
    if kind=='array': return 'items' in v
    if kind in ('name','literal_string','hex_string'): return 'decoded_bytes' in v
    if kind in ('integer','real','boolean'): return 'value' in v
    if kind=='indirect_ref': return 'object_number' in v and 'generation' in v
    return kind=='null'


def _canonical_raw(v):
    """Only canonical spellings are reconstructible; other raw bytes stay."""
    k=v.get('kind')
    if k=='name': return (b'/'+v['value'].encode('latin1')).hex()
    if k=='integer': return str(v['value']).encode('ascii').hex()
    if k=='real': return v['exact_ascii'].encode('ascii').hex()
    if k=='boolean': return (b'true' if v['value'] else b'false').hex()
    if k=='null': return b'null'.hex()
    if k=='indirect_ref': return f"{v['object_number']} {v['generation']} R".encode('ascii').hex()
    if k=='literal_string': return '28'+v['decoded_bytes']['hex']+'29'
    if k=='hex_string': return '3c'+v['decoded_bytes']['hex'].encode('ascii').hex()+'3e'
    return None


def _xref_raw(v):
    w=v.get('wire_record')
    if not isinstance(w,dict) or not {'offset_or_next_free_ascii','generation_ascii','space1','space2','status_octet','terminator_hex'}<=w.keys(): return None
    return (w['offset_or_next_free_ascii'].encode('ascii')+bytes([w['space1']])+w['generation_ascii'].encode('ascii')+bytes([w['space2'],w['status_octet']])+bytes.fromhex(w['terminator_hex'])).hex()


def _dictionary_entry(v):
    return isinstance(v.get('decoded_name'),str) and isinstance(v.get('raw_name'),dict) and 'value' in v


def _strip_derived(v):
    """Drop only fields equal to their deterministic reconstruction."""
    if _lexical_value(v):
        raw=_canonical_raw(v)
        if raw is not None and v.get('raw_hex')==raw: v.pop('raw_hex')
        if v['kind']=='name':
            if v.get('display')==display_text(v['value']): v.pop('display')
        elif v['kind'] in ('literal_string','hex_string'):
            if v.get('byte_display')==display_text(bytes.fromhex(v['decoded_bytes']['hex']).decode('latin1')): v.pop('byte_display')
    if _dictionary_entry(v):
        name=v['decoded_name']; hx=name.encode('latin1').hex()
        if v.get('decoded_name_display')==display_text(name): v.pop('decoded_name_display')
        if v.get('decoded_name_hex')==hx: v.pop('decoded_name_hex')
        if v.get('raw_name_hex')=='2f'+hx: v.pop('raw_name_hex')
    raw=_xref_raw(v)
    if raw is not None and v.get('raw_hex')==raw: v.pop('raw_hex')
    if isinstance(v.get('operator'),str) and isinstance(v.get('operator_token'),dict) and isinstance(v.get('operands'),list):
        op=v['operator']
        if v.get('operator_display')==display_text(op): v.pop('operator_display')
        if v.get('operator_raw_hex')==op.encode('latin1').hex(): v.pop('operator_raw_hex')
        if v.get('operand_count')==len(v['operands']): v.pop('operand_count')
    return v


def _restore_derived(v):
    if _lexical_value(v):
        raw=_canonical_raw(v)
        if raw is not None: v.setdefault('raw_hex',raw)
        if v['kind']=='name': v.setdefault('display',display_text(v['value']))
        elif v['kind'] in ('literal_string','hex_string'):
            v.setdefault('byte_display',display_text(bytes.fromhex(v['decoded_bytes']['hex']).decode('latin1')))
    if _dictionary_entry(v):
        name=v['decoded_name']; hx=name.encode('latin1').hex()
        v.setdefault('decoded_name_display',display_text(name)); v.setdefault('decoded_name_hex',hx); v.setdefault('raw_name_hex','2f'+hx)
    raw=_xref_raw(v)
    if raw is not None: v.setdefault('raw_hex',raw)
    if isinstance(v.get('operator'),str) and isinstance(v.get('operator_token'),dict) and isinstance(v.get('operands'),list):
        op=v['operator']; v.setdefault('operator_display',display_text(op)); v.setdefault('operator_raw_hex',op.encode('latin1').hex()); v.setdefault('operand_count',len(v['operands']))
    return v


def _object_locator(o):
    return {'id':o['id'],'physical_offset':o.get('physical_offset'),'container_offset':o.get('container_offset'),'member_index':o.get('member_index')}


def _locator_key(o):
    return (o['id']['object_number'],o['id']['generation'],o.get('physical_offset'),o.get('container_offset'),o.get('member_index'))


def compact_report(report, content_operations='packed'):
    """Encode a sanitized full report as compact schema 3.0 without data loss.

    Content modes: packed = [operator, offset, length, operands] rows (buffer
    inherited from content); full = named operation fields, with redundant
    derived fields omitted. Both retain every operation and operand. Unexpected
    operation shapes remain dictionaries. Noncanonical raw bytes are retained.
    Shared lexical values use {"$value": index}; object locators use object
    table indices, and xref entry arrays use xref_records indices. Distinct
    physical records are not merged just because their interpreted values agree.
    """
    if report.get('schema_version')!='2.0': raise ValueError('expected full schema 2.0')
    if content_operations not in ('packed','full'): raise ValueError('invalid content operations mode')
    # Shallow copies keep the parser's shared lexical-value identities intact.
    out=dict(report); out['schema_version']='3.0'; out['scan_mode']='compact'
    out['content_operations_mode']=content_operations
    out['full_schema_version']='2.0'
    records=[]; record_ids={}
    def xrefs(entries):
        result=[]
        for e in entries:
            key=id(e)
            if key not in record_ids:
                record_ids[key]=len(records); records.append(e)
            result.append(record_ids[key])
        return result
    revisions=[]
    for r in report['revisions']:
        row=dict(r)
        for field in ('primary_index','supplemental_index'):
            if r[field] is not None:
                row[field]=dict(r[field],entries=xrefs(r[field]['entries']))
        row['effective_local_entries']=xrefs(r['effective_local_entries']); revisions.append(row)
    out['revisions']=revisions; out['effective_xref']=xrefs(report['effective_xref']); out['xref_records']=records
    # Physical objects first (original order), then compressed members. A member
    # belongs to its physical container even when its PDF object ID is reused.
    physical=report['objects']; objects=list(physical); object_ids={id(o):i for i,o in enumerate(objects)}
    for o in physical:
        for m in o.get('object_stream',{}).get('members',[]):
            if id(m) not in object_ids: object_ids[id(m)]=len(objects); objects.append(m)
    locators={_locator_key(o):i for i,o in enumerate(objects)}
    id_views={id(o['id']):i for i,o in enumerate(objects)}
    out['physical_object_count']=len(physical); out['objects']=[]
    for o in objects:
        row=dict(o)
        if 'object_stream' in o:
            os_view=o['object_stream']; row['object_stream']=dict(os_view,members=[object_ids[id(m)] for m in os_view['members']])
        if content_operations=='packed' and 'content' in o:
            content=o['content']; ops=[]
            for op in content['operations']:
                token=op['operator_token']; text=op['operator']
                # Exact shape check guarantees that future extra fields are not lost.
                if (set(op)=={'operator','operator_display','operator_raw_hex','operator_token','operands','operand_count'}
                        and set(token)=={'offset','length','buffer_id'} and token['buffer_id']==content['buffer_id']
                        and op['operator_display']==display_text(text) and op['operator_raw_hex']==text.encode('latin1').hex()
                        and op['operand_count']==len(op['operands'])):
                    ops.append([text,token['offset'],token['length'],op['operands']])
                else: ops.append(op)
            row['content']=dict(content,operations=ops)
        out['objects'].append(row)
    for field in ('effective_objects','historical_or_non_active_objects'):
        out[field]=[locators[_locator_key(o)] if _locator_key(o) in locators and o==_object_locator(objects[locators[_locator_key(o)]]) else o for o in report[field]]
    history=[]
    for h in report['object_history']:
        loc={'id':{'object_number':h['object_number'],'generation':h['generation']},'physical_offset':h['physical_offset'],'container_offset':h['container_offset'],'member_index':h['member_index']}
        i=locators.get(_locator_key(loc))
        if i is not None and set(h)=={'revision_id','object_number','generation','physical_offset','container_offset','member_index'}:
            history.append({'revision_id':h['revision_id'],'object_ref':i})
        else: history.append(h)
    out['object_history']=history
    def object_reference(row):
        i=id_views.get(id(row.get('object_id')))
        if i is None: return row
        result=dict(row); result.pop('object_id'); result['object_ref']=i; return result
    out['typed_views']={k:[object_reference(row) for row in rows] for k,rows in report['typed_views'].items()}
    for field in ('security_indicators','historical_security_indicators'):
        out[field]=[object_reference(row) for row in report[field]]
    # Count shared parsed nodes by identity, traversing each container once.
    # A shared parent already eliminates duplication of its single-use children.
    counts=Counter(); visited=set(); buffer_map=['file']; buffer_ids={'file':0}
    def discover(v):
        if not isinstance(v,(dict,list)): return
        key=id(v)
        if isinstance(v,dict) and _lexical_value(v): counts[key]+=1
        if key in visited: return
        visited.add(key)
        if isinstance(v,dict):
            bid=v.get('buffer_id')
            if isinstance(bid,str) and bid not in buffer_ids:
                buffer_ids[bid]=len(buffer_map); buffer_map.append(bid)
            for x in v.values(): discover(x)
        else:
            for x in v: discover(x)
    discover(out)
    pool=[]; value_ids={}
    def pack(v,definition=False):
        if isinstance(v,list): return [pack(x) for x in v]
        if not isinstance(v,dict): return v
        key=id(v)
        if not definition and counts.get(key,0)>1:
            if key not in value_ids:
                i=len(pool); value_ids[key]=i; pool.append(None); pool[i]=pack(v,True)
            return {'$value':value_ids[key]}
        if set(v)=={'$value'} and type(v['$value']) is int: raise ValueError('reserved compact reference collision')
        result=_strip_derived(dict(v))
        return {k:buffer_ids[x] if k=='buffer_id' and isinstance(x,str) else pack(x) for k,x in result.items()}
    result=pack(out); result['shared_values']=pool; result['buffer_map']=buffer_map
    return result


def expand_compact_report(report):
    """Reconstruct full schema 2.0 from a compact report produced by this tool.

    Intended for trusted analyzer output, not arbitrary external JSON. The
    returned data may share Python containers; JSON serialization is unchanged.
    """
    if report.get('schema_version')!='3.0' or report.get('scan_mode')!='compact': raise ValueError('expected compact schema 3.0')
    if report.get('full_schema_version')!='2.0': raise ValueError('unsupported full schema')
    pool=report['shared_values']; buffers=report['buffer_map']; cache={}; active=set()
    def lookup(table,i):
        if type(i) is not int or not 0<=i<len(table): raise ValueError('invalid compact reference')
        return table[i]
    def unpack(v):
        if isinstance(v,list): return [unpack(x) for x in v]
        if not isinstance(v,dict): return v
        if set(v)=={'$value'} and type(v['$value']) is int:
            i=v['$value']
            if i in active: raise ValueError('cyclic compact value reference')
            if i not in cache:
                active.add(i); cache[i]=unpack(lookup(pool,i)); active.remove(i)
            return cache[i]
        return _restore_derived({k:lookup(buffers,x) if k=='buffer_id' and type(x) is int else unpack(x) for k,x in v.items()})
    metadata={'scan_mode','content_operations_mode','full_schema_version','shared_values','buffer_map'}
    out=unpack({k:v for k,v in report.items() if k not in metadata}); out['schema_version']='2.0'
    records=out.pop('xref_records')
    for r in out['revisions']:
        for field in ('primary_index','supplemental_index'):
            if r[field] is not None: r[field]['entries']=[lookup(records,i) for i in r[field]['entries']]
        r['effective_local_entries']=[lookup(records,i) for i in r['effective_local_entries']]
    out['effective_xref']=[lookup(records,i) for i in out['effective_xref']]
    objects=out['objects']; physical_count=out.pop('physical_object_count')
    if type(physical_count) is not int or not 0<=physical_count<=len(objects): raise ValueError('invalid physical object count')
    for o in objects:
        if 'object_stream' in o: o['object_stream']['members']=[lookup(objects,i) for i in o['object_stream']['members']]
        if 'content' in o and report['content_operations_mode']=='packed':
            content=o['content']; ops=[]
            for op in content['operations']:
                if isinstance(op,list):
                    text,offset,length,operands=op
                    op=_restore_derived({'operator':text,'operator_token':{'offset':offset,'length':length,'buffer_id':content['buffer_id']},'operands':operands})
                ops.append(op)
            content['operations']=ops
    for field in ('effective_objects','historical_or_non_active_objects'):
        out[field]=[_object_locator(lookup(objects,i)) if type(i) is int else i for i in out[field]]
    history=[]
    for h in out['object_history']:
        if 'object_ref' in h:
            o=_object_locator(lookup(objects,h['object_ref'])); h={'revision_id':h['revision_id'],'object_number':o['id']['object_number'],'generation':o['id']['generation'],'physical_offset':o['physical_offset'],'container_offset':o['container_offset'],'member_index':o['member_index']}
        history.append(h)
    out['object_history']=history
    def restore_object(row):
        if 'object_ref' in row: row['object_id']=lookup(objects,row.pop('object_ref'))['id']
    for rows in out['typed_views'].values():
        for row in rows: restore_object(row)
    for field in ('security_indicators','historical_security_indicators'):
        for row in out[field]: restore_object(row)
    out['objects']=objects[:physical_count]
    return out


def metadata_report(report, analyzer):
    """Project the effective document metadata from the existing structural scan.

    The full parser still runs, so diagnostic and encryption policies are shared
    by all modes. This intentionally omits detailed object, content and xref
    tables. Metadata is document-level (effective /Info and catalog /Metadata),
    not a reconstruction of historical or per-page metadata. XMP is returned
    as inert XML text, never parsed as XML or used to retrieve resources.
    """
    trail=report['effective_trailer']; index=analyzer.current

    def target(value):
        if value is None: return None, None, 'absent'
        if value['kind']=='null': return None, None, 'explicit_null'
        if ref(value):
            try:
                obj=analyzer.resolve(value,index)
                return obj['value'],obj,'resolved'
            except ParseError: return None,None,'unresolved_reference'
        return value,None,'direct'

    def location(obj):
        return _object_locator(obj) if obj is not None else None

    info_ref=trail.get('Info'); info_value,info_obj,info_status=target(info_ref)
    info={'status':info_status,'reference':info_ref,'object':location(info_obj),
          'dictionary':None,'text_fields':{},'date_fields':{}}
    if info_value is not None:
        if info_value['kind']!='dictionary' or (info_obj and 'stream' in info_obj):
            info.update(status='invalid_type',raw_value=info_value)
        else:
            info['dictionary']=info_value
            # Reuse the parser's exact text/date projections for the effective
            # Info dictionary (including indirect values and encrypted status).
            row=next((r for r in report['typed_views']['document_info']
                      if r['source']==info_value['source']),None)
            if row is not None:
                for key in ('text_fields','date_fields','parameter_status','resolved_parameters'):
                    info[key]=row[key]
            else:
                # A dictionary resolved via a nonstandard layout may lack a
                # typed view. Keep its raw bytes and report this explicitly.
                info['status']='typed_view_unavailable'

    root_ref=trail.get('Root'); root,root_obj,root_status=target(root_ref)
    catalog={'status':root_status,'reference':root_ref,'object':location(root_obj),
             'parameters':{},'language':None}
    d={}
    if root is not None:
        if root['kind']!='dictionary' or (root_obj and 'stream' in root_obj):
            catalog.update(status='invalid_type',raw_value=root)
        else:
            d=kv(root)
            catalog['parameters']={k:d.get(k) for k in ('Type','Version','Extensions','Lang','Pages','Metadata','PageLayout','PageMode','MarkInfo','NeedsRendering')}
            lang,_,lang_status=target(d.get('Lang'))
            if lang is not None:
                catalog['language']={'status':'encrypted_or_unavailable'} if analyzer.encrypted else text_string(lang) or {'status':'wrong_type'}
            elif lang_status not in ('absent','explicit_null'):
                catalog['language']={'status':lang_status}
    pages,pages_obj,pages_status=target(d.get('Pages'))
    if pages is not None and (pages['kind']!='dictionary' or (pages_obj and 'stream' in pages_obj)):
        pages_status='invalid_type'; pages=None
    count=kv(pages).get('Count'); resolved_count,_,count_status=target(count)
    n=integer(resolved_count)
    page_summary={'root_reference':d.get('Pages'),'root_object':location(pages_obj),
                  'root_status':pages_status,'declared_count_value':count,
                  'declared_count':n if n is not None and n>=0 else None,
                  'count_status':'invalid_count' if resolved_count is not None and (n is None or n<0) else count_status,
                  'parsed_page_object_count':len(report['typed_views']['page']),
                  'count_policy':'Declared root Count and number of parsed active page dictionary views; not a validated reachable page count.'}

    md_ref=d.get('Metadata'); md,md_obj,md_status=target(md_ref)
    xmp={'status':md_status,'reference':md_ref,'object':location(md_obj),
         'dictionary':md,'stream':None,'encoding':None,'xml_text':None}
    if md is not None:
        if md_obj is None or 'stream' not in md_obj:
            xmp['status']='invalid_type'
        else:
            stream=md_obj['stream']; xmp['stream']=stream
            if stream.get('decode_status')!='decoded':
                xmp['status']=stream.get('decode_status','unavailable')
            elif md_obj['physical_offset'] not in analyzer.decoded:
                xmp['status']='decoded_buffer_unavailable'
            else:
                raw,bid=analyzer.decoded[md_obj['physical_offset']]
                xmp['decoded_source']=span(0,len(raw),bid)
                if len(raw)>MAX_TOKEN:
                    xmp['status']='text_limit_exceeded'
                elif scalar(kv(md).get('Subtype'))!='XML':
                    xmp['status']='unsupported_metadata_subtype'
                else:
                    # Recognize common XML Unicode encodings, including BOMs.
                    # No XML engine, entity expansion, or external access.
                    if raw.startswith((b'\xff\xfe\x00\x00',b'\x00\x00\xfe\xff')): enc='utf-32'
                    elif raw.startswith((b'\xfe\xff',b'\xff\xfe')): enc='utf-16'
                    elif raw.startswith(b'\xef\xbb\xbf'): enc='utf-8-sig'
                    elif raw.startswith(b'\x00\x00\x00<'): enc='utf-32-be'
                    elif raw.startswith(b'<\x00\x00\x00'): enc='utf-32-le'
                    elif raw.startswith(b'\x00<'): enc='utf-16-be'
                    elif raw.startswith(b'<\x00'): enc='utf-16-le'
                    else: enc='utf-8'
                    xmp['encoding']=enc
                    try:
                        text=raw.decode(enc,'strict')
                        # Check the declaration against the observed byte encoding.
                        # This is not XML syntax or XMP semantic validation.
                        match=re.match(r'^<\?xml\s[^?]*?\bencoding\s*=\s*([\"\'])([^\"\']+)\1',text)
                        if match:
                            declared=match.group(2).lower().replace('_','-')
                            aliases={'utf-16be':'utf-16-be','utf-16le':'utf-16-le','utf-32be':'utf-32-be','utf-32le':'utf-32-le','us-ascii':'ascii'}
                            declared=aliases.get(declared,declared)
                            xmp['declared_encoding']=match.group(2)
                            observed=enc
                            if enc=='utf-8-sig': observed='utf-8'
                            elif enc=='utf-16': observed='utf-16-le' if raw.startswith(b'\xff\xfe') else 'utf-16-be'
                            elif enc=='utf-32': observed='utf-32-le' if raw.startswith(b'\xff\xfe') else 'utf-32-be'
                            supported={'utf-8','utf-16','utf-16-be','utf-16-le','utf-32','utf-32-be','utf-32-le','ascii'}
                            compatible=(declared==observed or declared in ('utf-16','utf-32') and observed.startswith(declared+'-') or declared=='ascii' and enc=='utf-8' and raw.isascii())
                            if declared not in supported:
                                xmp['status']='unsupported_xml_encoding'
                            elif not compatible:
                                xmp['status']='xml_encoding_mismatch'
                            else:
                                xmp.update(status='text_decoded',xml_text=text)
                        else:
                            xmp.update(status='text_decoded',xml_text=text)
                    except UnicodeError as exc:
                        xmp.update(status='invalid_encoding',error=str(exc))
    # Retain the source registry without unrelated stream payloads. Metadata
    # stream bytes are included only on explicit request, as in the full scan.
    buffers=[{k:v for k,v in b.items() if k!='base64'} for b in report['decoded_buffers']]
    if analyzer.include_streams and xmp.get('decoded_source'):
        xmp['decoded_base64']=base64.b64encode(analyzer.decoded[md_obj['physical_offset']][0]).decode('ascii')
    return {
        'schema_version':METADATA_SCHEMA_VERSION,'scan_mode':'metadata',
        'header_reference':report['header_reference'],'analysis_status':report['analysis_status'],
        'metadata_scope':'Effective document Info, catalog metadata stream and file properties; detailed and historical object data omitted.',
        'file':report['file'],'document_info':info,'catalog':catalog,'pages':page_summary,'xmp':xmp,
        'document_id':trail.get('ID'),'encryption_reference':trail.get('Encrypt'),
        'revision_count':len(report['revisions']),
        'revision_summary':[{'revision_id':r['revision_id'],'kind':r['kind'],'xref_offset':r['xref_offset'],'physical_revision':r['physical_revision'],'tail':r['tail']} for r in report['revisions']],
        'security_summary':{'active_indicator_count':len(report['security_indicators']),
                            'historical_indicator_count':len(report['historical_security_indicators']),
                            'signature_dictionary_count':len(report['typed_views']['signature']),
                            'embedded_file_dictionary_count':len(report['typed_views']['embedded_file'])},
        'decoded_buffers':buffers,'diagnostics':report['diagnostics'],
        'resource_limits':report['resource_limits'],'json_policy':report['json_policy'],
        'limitations':report['limitations']+['Metadata mode is a report projection of the full parser, not a faster scan. XML is decoded as text only; no XML validation or XMP property normalization. XMP text is limited to MAX_TOKEN bytes; other encodings and encrypted data can be unavailable. Use full or compact for detailed security analysis and historical metadata.']
    }


def main(argv=None):
    parser=argparse.ArgumentParser(description=f'PDF Analyzer {VERSION} | Credits: {CREDITS}. Passive PDF structural and metadata extraction.', epilog='Output: FILE_metadata.json, FILE_compact.json or FILE_full.json in the input directory.', allow_abbrev=False)
    parser.add_argument('--version',action='version',version=f'PDF Analyzer {VERSION} | Credits: {CREDITS}')
    parser.add_argument('pdf',type=Path,help='path to input PDF')
    parser.add_argument('--include-streams',action='store_true',help='include raw and decoded stream bytes as base64 (metadata mode: catalog metadata stream only)')
    parser.add_argument('--no-overwrite',action='store_true',help='refuse to replace an existing JSON report')
    modes=parser.add_mutually_exclusive_group()
    modes.add_argument('--scan:full',dest='scan_mode',action='store_const',const='full',help='original full JSON schema 2.0 and formatting')
    modes.add_argument('--scan:compact',dest='scan_mode',action='store_const',const='compact',help='lossless compact JSON schema 3.0')
    modes.add_argument('--scan:metadata',dest='scan_mode',action='store_const',const='metadata',help='document metadata JSON schema 4.0 (default)')
    parser.set_defaults(scan_mode='metadata')
    parser.add_argument('--content-operations',choices=('packed','full'),help='compact mode only: packed rows (default) or named operation fields')
    args=parser.parse_args(argv)
    if args.content_operations is not None and args.scan_mode!='compact': parser.error('--content-operations requires --scan:compact')
    path=args.pdf; output=path.with_name(f'{path.stem}_{args.scan_mode}.json')
    try:
        if not path.is_file(): raise OSError('input is not a regular file')
        if output.resolve()==path.resolve(): raise OSError('output would overwrite input')
        if output.exists() and os.path.samefile(output,path): raise OSError('output aliases input')
        if args.no_overwrite and output.exists(): raise OSError('output already exists')
        with path.open('rb') as f: data=f.read(MAX_FILE+1)
        if len(data)>MAX_FILE: raise OSError(f'input exceeds {MAX_FILE} byte limit')
        analyzer=Analyzer(data,args.include_streams); report=analyzer.analyze(); report['file']['name']=json_safe(path.name); report['file']['name_display']=display_text(path.name); report['file']['name_filesystem_bytes_hex']=os.fsencode(path.name).hex()
        report['json_policy']={'encoding':'UTF-8, ASCII-escaped JSON','nonfinite_numbers':'null; lexical numeric source retained','control_characters':'escaped by JSON encoder; display fields escape controls and format characters','unpaired_surrogates':'escaped as literal text; original filesystem bytes retained','binary_data':'hex or base64','duplicate_pdf_keys':'ordered entries retained; last occurrence used for projections'}
        if args.scan_mode=='metadata': report=metadata_report(report,analyzer)
        report=json_safe(report)
        if args.scan_mode=='compact': report=json_safe(compact_report(report,args.content_operations or 'packed'))
        tmp=None
        try:
            with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=output.parent,prefix='.'+output.name+'.',suffix='.tmp',delete=False) as f:
                tmp=Path(f.name)
                if args.scan_mode=='compact': json.dump(report,f,separators=(',',':'),ensure_ascii=True,allow_nan=False)
                else: json.dump(report,f,indent=2,ensure_ascii=True,allow_nan=False)
                f.write('\n'); f.flush(); os.fsync(f.fileno())
            if args.no_overwrite: os.link(tmp,output); tmp.unlink()
            else: os.replace(tmp,output)
        finally:
            if tmp is not None and tmp.exists(): tmp.unlink()
        print(f'{display_text(str(output))} ({report["analysis_status"]}; {len(report["diagnostics"])} diagnostics)')
        return 0 if report['analysis_status']=='extracted' else 2
    except (OSError,ParseError,ValueError,TypeError,RecursionError,MemoryError) as exc:
        print(f'pdf_analyzer: {display_text(str(exc))}',file=sys.stderr); return 1


if __name__=='__main__':
    sys.exit(main())
