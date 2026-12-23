package com.detorlab.apktool.engine;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class AxmlParser {

    public static class Result {
        public String packageName = "";
        public String versionName = "";
        public String versionCode = "";
        public String minSdk = "";
        public String targetSdk = "";
        public final List<String> permissions = new ArrayList<>();
        public final List<String> components = new ArrayList<>();
        public String formattedXml = "";
    }

    public static final int RES_STRING_POOL_TYPE = 0x0001;
    public static final int RES_XML_START_ELEMENT_TYPE = 0x0102;
    public static final int RES_XML_END_ELEMENT_TYPE = 0x0103;
    public static final int RES_XML_RESOURCE_MAP_TYPE = 0x0180;

    public static Result parse(byte[] data) {
        Result res = new Result();
        if (data == null || data.length < 16) {
            res.formattedXml = "<!-- Empty or invalid binary manifest -->";
            return res;
        }
        try {
            ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
            int fileType = buf.getShort(0) & 0xFFFF;
            if (fileType != 0x0003) {
                res.formattedXml = new String(data, StandardCharsets.UTF_8);
                return res;
            }

            List<String> strings = new ArrayList<>();
            StringBuilder xml = new StringBuilder();
            xml.append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");

            int offset = 8;
            int indent = 0;

            while (offset + 8 <= data.length) {
                int chunkType = buf.getShort(offset) & 0xFFFF;
                int headerSize = buf.getShort(offset + 2) & 0xFFFF;
                int chunkSize = buf.getInt(offset + 4);
                if (chunkSize <= 0 || offset + chunkSize > data.length) break;

                if (chunkType == RES_STRING_POOL_TYPE) {
                    parseStringPool(data, buf, offset, strings);
                } else if (chunkType == RES_XML_START_ELEMENT_TYPE) {
                    int nameIdx = buf.getInt(offset + 20);
                    int attrStart = buf.getShort(offset + 24) & 0xFFFF;
                    int attrSize = buf.getShort(offset + 26) & 0xFFFF;
                    int attrCount = buf.getShort(offset + 28) & 0xFFFF;

                    String tagName = getString(strings, nameIdx);
                    appendIndent(xml, indent);
                    xml.append("<").append(tagName);

                    int attrPos = offset + headerSize + attrStart;
                    for (int i = 0; i < attrCount; i++) {
                        if (attrPos + 20 > data.length) break;
                        int attrNameIdx = buf.getInt(attrPos + 4);
                        int rawValueIdx = buf.getInt(attrPos + 8);
                        int valueType = buf.get(attrPos + 15) & 0xFF;
                        int valueData = buf.getInt(attrPos + 16);

                        String attrName = getString(strings, attrNameIdx);
                        String attrVal = decodeAttrValue(strings, rawValueIdx, valueType, valueData);

                        xml.append("\n");
                        appendIndent(xml, indent + 1);
                        xml.append(attrName).append("=\"").append(attrVal).append("\"");

                        if ("manifest".equals(tagName)) {
                            if ("package".equals(attrName)) res.packageName = attrVal;
                            else if ("versionName".equals(attrName)) res.versionName = attrVal;
                            else if ("versionCode".equals(attrName)) res.versionCode = attrVal;
                        } else if ("uses-sdk".equals(tagName)) {
                            if ("minSdkVersion".equals(attrName)) res.minSdk = attrVal;
                            else if ("targetSdkVersion".equals(attrName)) res.targetSdk = attrVal;
                        } else if ("uses-permission".equals(tagName) || "uses-permission-sdk-23".equals(tagName)) {
                            if ("name".equals(attrName) && !attrVal.isEmpty()) {
                                res.permissions.add(attrVal);
                            }
                        } else if ("activity".equals(tagName) || "service".equals(tagName)
                                || "receiver".equals(tagName) || "provider".equals(tagName)) {
                            if ("name".equals(attrName) && !attrVal.isEmpty()) {
                                res.components.add(tagName + ": " + attrVal);
                            }
                        }

                        attrPos += (attrSize > 0 ? attrSize : 20);
                    }
                    xml.append(">\n");
                    indent++;
                } else if (chunkType == RES_XML_END_ELEMENT_TYPE) {
                    indent = Math.max(0, indent - 1);
                    int nameIdx = buf.getInt(offset + 20);
                    String tagName = getString(strings, nameIdx);
                    appendIndent(xml, indent);
                    xml.append("</").append(tagName).append(">\n");
                }

                offset += chunkSize;
            }
            res.formattedXml = xml.toString();
        } catch (Exception e) {
            res.formattedXml = "<!-- Manifest decode warning: " + e.getMessage() + " -->";
        }
        return res;
    }

    public static void parseStringPool(byte[] data, ByteBuffer buf, int offset, List<String> out) {
        int stringCount = buf.getInt(offset + 8);
        int flags = buf.getInt(offset + 16);
        int stringsStart = buf.getInt(offset + 20);
        boolean isUtf8 = (flags & (1 << 8)) != 0;

        int offsetsBase = offset + 28;
        int poolDataStart = offset + stringsStart;

        for (int i = 0; i < stringCount; i++) {
            int strOff = buf.getInt(offsetsBase + i * 4);
            int pos = poolDataStart + strOff;
            if (pos < 0 || pos >= data.length) {
                out.add("");
                continue;
            }
            if (isUtf8) {
                int u16len = data[pos] & 0xFF;
                pos += ((u16len & 0x80) != 0) ? 2 : 1;
                if (pos >= data.length) { out.add(""); continue; }
                int u8len = data[pos] & 0xFF;
                if ((u8len & 0x80) != 0 && pos + 1 < data.length) {
                    u8len = ((u8len & 0x7F) << 8) | (data[pos + 1] & 0xFF);
                    pos += 2;
                } else {
                    pos += 1;
                }
                if (pos + u8len <= data.length && u8len >= 0) {
                    out.add(new String(data, pos, u8len, StandardCharsets.UTF_8));
                } else {
                    out.add("");
                }
            } else {
                if (pos + 2 > data.length) { out.add(""); continue; }
                int charLen = buf.getShort(pos) & 0xFFFF;
                pos += 2;
                if ((charLen & 0x8000) != 0 && pos + 2 <= data.length) {
                    charLen = ((charLen & 0x7FFF) << 16) | (buf.getShort(pos) & 0xFFFF);
                    pos += 2;
                }
                int byteLen = charLen * 2;
                if (pos + byteLen <= data.length && byteLen >= 0) {
                    out.add(new String(data, pos, byteLen, StandardCharsets.UTF_16LE));
                } else {
                    out.add("");
                }
            }
        }
    }

    public static String decodeAttrValue(List<String> strings, int rawIdx, int type, int data) {
        if (type == 0x03) return getString(strings, data);
        if (rawIdx >= 0 && rawIdx < strings.size()) return strings.get(rawIdx);
        switch (type) {
            case 0x01: return "@0x" + Integer.toHexString(data);
            case 0x10: return String.valueOf(data);
            case 0x11: return "0x" + Integer.toHexString(data);
            case 0x12: return data != 0 ? "true" : "false";
            default: return String.valueOf(data);
        }
    }

    public static String getString(List<String> list, int idx) {
        if (idx >= 0 && idx < list.size()) return list.get(idx);
        return "";
    }

    private static void appendIndent(StringBuilder sb, int level) {
        for (int i = 0; i < level; i++) sb.append("  ");
    }
}
