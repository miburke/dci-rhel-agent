#!/usr/bin/python3
from __future__ import absolute_import
from __future__ import print_function

import codecs
import os
import re
import tempfile
import xml.etree.ElementTree as ET

from ansible.module_utils.basic import AnsibleModule

# A byte order mark names the encoding.  UTF-32 has to be tried before UTF-16:
# the little endian UTF-32 mark starts with the little endian UTF-16 one.
BOMS = (
    (codecs.BOM_UTF32_LE, 'utf-32-le'),
    (codecs.BOM_UTF32_BE, 'utf-32-be'),
    (codecs.BOM_UTF8, 'utf-8-sig'),
    (codecs.BOM_UTF16_LE, 'utf-16-le'),
    (codecs.BOM_UTF16_BE, 'utf-16-be'),
)
DECLARED_ENCODING = re.compile(br'''<\?xml[^>]*?encoding\s*=\s*["']([A-Za-z0-9._-]+)["']''')


def compile_patterns(module):
    compiled = []
    for index, pattern in enumerate(module.params['patterns']):
        if 'regexp' not in pattern:
            module.fail_json(msg="pattern %d has no 'regexp'" % index)
        regexp = pattern['regexp']
        if not regexp:
            # Nothing was collected for this pattern.  An empty regexp matches
            # at every position, which would pepper the file with the
            # replacement, so skip it.
            continue
        try:
            # re.MULTILINE to match the behaviour of the replace module, whose
            # patterns are reused here.
            compiled.append((re.compile(regexp, re.MULTILINE),
                             pattern.get('replace') or ''))
        except re.error as err:
            # The pattern itself is a secret, so it is never echoed back.
            module.fail_json(msg="pattern %d does not compile: %s" % (index, err))
    return compiled


def redact(value, compiled):
    if not value:
        return value, False
    redacted = value
    for regexp, replacement in compiled:
        redacted = regexp.sub(replacement, redacted)
    return redacted, redacted != value


# A reasonable, ASCII-centric approximation of the XML Name production.
# Element and attribute names are written out raw (no entity escaping), so a
# redacted name has to stay inside this syntax or the file can't be
# serialized as valid XML.
XML_NAME_RE = re.compile(r'^[A-Za-z_:][-.\w:]*$')


def is_valid_name(name):
    return bool(name) and XML_NAME_RE.match(name) is not None


def redact_tree(tree, compiled):
    changed = False
    unsafe = False
    for element in tree.iter():
        # Comments and processing instructions (parse_with_comments keeps
        # them in the tree) use ET.Comment/ET.ProcessingInstruction as their
        # "tag", not a real name, so only redact actual element tags.
        if isinstance(element.tag, str):
            new_tag, hit = redact(element.tag, compiled)
            if hit:
                changed = True
                if is_valid_name(new_tag):
                    element.tag = new_tag
                else:
                    unsafe = True

        element.text, hit = redact(element.text, compiled)
        changed = changed or hit
        element.tail, hit = redact(element.tail, compiled)
        changed = changed or hit

        renamed_attrib = {}
        for name, value in element.attrib.items():
            new_name, name_hit = redact(name, compiled)
            new_value, value_hit = redact(value, compiled)
            if name_hit:
                changed = True
                if not is_valid_name(new_name) or new_name in renamed_attrib:
                    unsafe = True
                    new_name = name
            changed = changed or value_hit
            renamed_attrib[new_name] = new_value
        element.attrib.clear()
        element.attrib.update(renamed_attrib)
    return changed, unsafe


def parse_with_comments(path):
    try:
        parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True,
                                                    insert_pis=True))
    except TypeError:
        parser = None
    return ET.parse(path, parser=parser)


def markers_of(compiled):
    markers = []
    for _, replacement in compiled:
        marker = re.sub(r'\\g<\d+>|\\\d', '', replacement)
        if marker:
            markers.append(marker)
            markers.append(marker.replace('&', '&amp;').replace('<', '&lt;')
                           .replace('>', '&gt;').replace('"', '&quot;'))
    return markers


def still_matches(text, compiled, markers):
    # Blank out marker occurrences with a newline rather than deleting them
    # outright.  Deleting a marker can splice the real text on either side
    # of it back together and manufacture a match that was never actually
    # there (e.g. an unquoted-value fallback like "\S+" reading through to
    # unrelated text past where the marker used to be).  A newline can't be
    # bridged that way: it isn't part of any "[ \t=]" prefix class and isn't
    # matched by "\S", so it still blocks that kind of fallback from
    # latching onto the marker's own text, without opening this new gap.
    probe = text
    for marker in markers:
        probe = probe.replace(marker, '\n')
    return any(regexp.search(probe) for regexp, _ in compiled)


def values_match(tree, compiled, markers):
    for element in tree.iter():
        values = [element.text, element.tail] + list(element.attrib.values())
        if isinstance(element.tag, str):
            values.append(element.tag)
        values.extend(element.attrib.keys())
        for value in values:
            if value and still_matches(value, compiled, markers):
                return True
    return False


def write_tree(module, tree, path):
    handle, temp_path = tempfile.mkstemp(dir=os.path.dirname(path))
    os.close(handle)
    try:
        tree.write(temp_path, encoding='utf-8', xml_declaration=True)
    except Exception as err:
        os.unlink(temp_path)
        module.fail_json(msg="could not write the redacted copy of %s: %s" % (path, err))
    module.atomic_move(temp_path, path)


def detect_wide_encoding(raw):
    # Per XML spec Appendix F: a UTF-16/UTF-32 document with no BOM still
    # gives itself away, because every well-formed XML document starts with
    # '<' (U+003C), and how NUL bytes interleave around that first
    # character pins down the width and byte order.  Without this check,
    # such a file falls through to the UTF-8 fallback below, which decodes
    # "successfully" (surrogateescape never raises) but turns every real
    # character into itself-plus-stray-NULs - so a credential in it would
    # never match any redaction pattern and would be uploaded as-is.
    head = raw[:4]
    if len(head) < 4:
        return None
    if head[0:3] == b'\x00\x00\x00' and head[3] != 0:
        return 'utf-32-be'
    if head[1:4] == b'\x00\x00\x00' and head[0] != 0:
        return 'utf-32-le'
    if head[0] == 0 and head[2] == 0 and head[1] != 0 and head[3] != 0:
        return 'utf-16-be'
    if head[1] == 0 and head[3] == 0 and head[0] != 0 and head[2] != 0:
        return 'utf-16-le'
    return None


def read_text(path):
    with open(path, 'rb') as handle:
        raw = handle.read()

    encoding = None
    for bom, candidate in BOMS:
        if raw.startswith(bom):
            encoding = candidate
            break

    if encoding is None:
        encoding = detect_wide_encoding(raw)

    if encoding is None:
        # No mark and not a wide encoding, so the declaration (if any) is in
        # an ASCII compatible encoding.
        declared = DECLARED_ENCODING.match(raw[:256])
        if declared:
            try:
                name = declared.group(1).decode('ascii')
                codecs.lookup(name)
                encoding = name
            except (LookupError, UnicodeDecodeError):
                encoding = None

    for candidate in (encoding, 'utf-8'):
        if candidate is None:
            continue
        try:
            text = raw.decode(candidate, 'surrogateescape')
        except (LookupError, UnicodeDecodeError, UnicodeError):
            continue
        if '\x00' in text:
            # A real XML document can never contain a NUL character, so one
            # showing up here means this guess is wrong - most likely a wide
            # encoding this function doesn't recognize.  Decoding as UTF-8
            # "succeeds" regardless of the real encoding (surrogateescape
            # never raises), so this is the only signal available; silently
            # keeping a wrong guess is what lets a credential slip through
            # redaction unmatched; use the file instead.
            continue
        return text, candidate
    raise ValueError("could not determine a usable text encoding for %s" % path)


def split_markup(text):
    """Split text into a list of (segment, kind) pairs covering the whole
    string in order, with kind one of:
      'text'    - ordinary text; redact normally.
      'tag'     - a '<...>' element tag; only its attribute values should
                  be redacted (see redact_tag()).
      'comment' - a whole '<!--...-->' comment, delimiters included; its
                  inner text is free-form and should be redacted normally.
      'cdata'   - a whole '<![CDATA[...]]>' section, delimiters included;
                  its inner text is literal and should be redacted normally.
      'pi'      - a whole '<?...?>' processing instruction, delimiters
                  included; its inner text should be redacted normally.

    A plain "read to the next '>'" split (what re.split(r'(<[^>]*>)', text)
    and an earlier version of this function both did) treats comments,
    CDATA sections and processing instructions the same as ordinary tags:
    an opaque span to leave untouched.  That exempts whatever text sits
    inside one of them from redaction entirely - e.g. a credential in a
    <!-- build comment --> or logged command output inside a CDATA section,
    both realistic in artifacts this module handles - and, because '>' can
    legally appear inside a comment/CDATA/PI before its real terminator, it
    can also mis-split them.  This looks for each construct's own
    terminator ('-->', ']]>', '?>') instead of a bare '>'.
    """
    segments = []
    pos = 0
    length = len(text)
    while pos < length:
        start = text.find('<', pos)
        if start == -1:
            segments.append((text[pos:], 'text'))
            break

        if text.startswith('<!--', start):
            end = text.find('-->', start + 4)
            kind, width = 'comment', 3
        elif text.startswith('<![CDATA[', start):
            end = text.find(']]>', start + 9)
            kind, width = 'cdata', 3
        elif text.startswith('<?', start):
            end = text.find('?>', start + 2)
            kind, width = 'pi', 2
        else:
            end = text.find('>', start + 1)
            kind, width = 'tag', 1

        if end == -1:
            # No terminator anywhere in the rest of the text: give up on
            # parsing any more markup and treat everything from here (pos,
            # not start) to the end as one block of plain text, so a
            # credential that straddles this '<' - e.g. a value containing
            # a literal, unescaped '<' - is still matched as a whole
            # instead of being cut in two right at this cutoff point.
            segments.append((text[pos:], 'text'))
            break

        if start > pos:
            segments.append((text[pos:start], 'text'))
        end += width
        segments.append((text[start:end], kind))
        pos = end
    return segments


ATTR_VALUE_RE = re.compile(r'''=(\s*)("[^"]*"|'[^']*')''')


def redact_tag(tag, compiled):
    """Redact credentials from a '<...>' tag's attribute values only.

    The tag name, attribute names, and surrounding syntax ('<', '>', '=',
    whitespace) are left untouched, so a credential sitting in an opening
    tag's attribute (e.g. <item password="secret">) still gets redacted
    without risking the tag's own structure.
    """
    def repl(match):
        space, quoted = match.groups()
        quote = quoted[0]
        inner = quoted[1:-1]
        for regexp, replacement in compiled:
            inner = regexp.sub(replacement, inner)
        return '=' + space + quote + inner + quote
    return ATTR_VALUE_RE.sub(repl, tag)


def redact_wrapped(segment, prefix, suffix, compiled):
    """Redact credentials from the inner text of a prefix/suffix-delimited
    construct (comment, CDATA section, or processing instruction), leaving
    the delimiters themselves untouched."""
    inner = segment[len(prefix):-len(suffix)]
    for regexp, replacement in compiled:
        inner = regexp.sub(replacement, inner)
    return prefix + inner + suffix


def redact_segment(segment, kind, compiled):
    if kind == 'tag':
        return redact_tag(segment, compiled)
    if kind == 'comment':
        return redact_wrapped(segment, '<!--', '-->', compiled)
    if kind == 'cdata':
        return redact_wrapped(segment, '<![CDATA[', ']]>', compiled)
    if kind == 'pi':
        return redact_wrapped(segment, '<?', '?>', compiled)
    for regexp, replacement in compiled:
        segment = regexp.sub(replacement, segment)
    return segment


def redact_as_text(module, path, compiled):
    try:
        original, encoding = read_text(path)
    except ValueError as err:
        # This is the last line of defense before a file is either left
        # alone or uploaded, so an unreadable encoding has to stop the task
        # rather than silently redact (and therefore upload) raw bytes that
        # were never decoded, and so never matched, in the first place.
        module.fail_json(msg="%s: %s" % (path, err))
    # Redact ordinary text normally, so a greedy fallback pattern (e.g. the
    # "\S+" unquoted-value branch of credential_arg_regexp) cannot eat into
    # real markup, such as a following closing tag.  Tags, comments, CDATA
    # sections, and processing instructions each get their own handling
    # (see redact_segment()) rather than being skipped outright - skipping
    # them would let a credential sitting in any of them reach the upload
    # unredacted.
    redacted = ''.join(redact_segment(segment, kind, compiled)
                        for segment, kind in split_markup(original))
    # Last check before this is reported on or written out: confirm none of
    # the patterns still match.  markers_of() + still_matches() is the same
    # marker-aware check the tree-based path already uses, so the
    # replacement text itself (which can incidentally satisfy a generic
    # pattern, e.g. "\S+" latching onto part of it) doesn't trip this.  This
    # also has to run even when redacted == original: a context-sensitive
    # pattern (e.g. one with a lookbehind) can fail to match within a
    # segment taken out of its surrounding context, yet still match once
    # everything is joined back together, so "nothing changed" doesn't by
    # itself mean nothing matches.  A real residual match means this
    # function's best-effort segmenting missed something, so refuse to
    # write the file (or report a clean no-op) and fail the task instead -
    # in check mode or not, the same way an unsafe element/attribute name
    # refuses the tree-based path above.
    if still_matches(redacted, compiled, markers_of(compiled)):
        module.fail_json(msg="%s still matches a credential pattern after "
                              "plain-text redaction; refusing to write it" % path)
    if redacted == original or module.check_mode:
        return redacted != original
    handle, temp_path = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(handle, 'wb') as temp_file:
        temp_file.write(redacted.encode(encoding, 'surrogateescape'))
    module.atomic_move(temp_path, path)
    return True


def main():
    module = AnsibleModule(
        argument_spec=dict(
            path=dict(type='path', required=True),
            patterns=dict(type='list', elements='dict', required=True, no_log=True),
        ),
        supports_check_mode=True,
    )
    path = module.params['path']
    compiled = compile_patterns(module)
    markers = markers_of(compiled)
    try:
        original, _ = read_text(path)
        tree = parse_with_comments(path)
    except (ET.ParseError, ValueError, LookupError) as err:
        changed = redact_as_text(module, path, compiled)
        module.exit_json(changed=changed, path=path, well_formed=False,
                         msg="%s is not well formed XML (%s), redacted as plain text" % (path, err))
    except (IOError, OSError) as err:
        module.fail_json(msg="could not read %s: %s" % (path, err))
    changed, unsafe = redact_tree(tree, compiled)
    if not changed and still_matches(original, compiled, markers):
        changed = True
    if unsafe:
        # A credential was found inside an element or attribute name.  Those
        # are written out raw, with no entity escaping, so the marker can't
        # be substituted in place without producing invalid XML, and the
        # plain-text fallback below deliberately leaves markup alone.  There
        # is no safe way to redact this in place, so refuse to upload it.
        module.fail_json(msg="%s has a credential embedded in an XML element "
                              "or attribute name and cannot be redacted safely" % path)
    if changed and not module.check_mode:
        if values_match(tree, compiled, markers):
            # Nothing should reach this, but an upload must never carry a
            # credential: redact the file as plain text instead.
            redact_as_text(module, path, compiled)
            module.exit_json(changed=True, path=path, well_formed=False,
                             msg="%s still matched after redaction, redacted as plain text" % path)
        write_tree(module, tree, path)
    module.exit_json(changed=changed, path=path, well_formed=True)

if __name__ == '__main__':
    main()
