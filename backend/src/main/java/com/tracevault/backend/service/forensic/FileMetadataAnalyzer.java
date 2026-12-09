package com.tracevault.backend.service.forensic;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import javax.imageio.ImageIO;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

import com.tracevault.backend.enms.EvidenceFormat;
import com.tracevault.backend.enms.FindingModule;
import com.tracevault.backend.enms.FindingSeverity;
import com.tracevault.backend.service.forensic.ForensicModels.DetectedFinding;
import com.tracevault.backend.service.forensic.ForensicModels.ExtractedMetadata;
import com.tracevault.backend.service.forensic.ForensicModels.FileMetadataResult;

/**
 * Performs read-only integrity verification, magic-byte validation, and
 * format-specific metadata extraction with anomaly detection.
 */
@Component
public class FileMetadataAnalyzer {

    private static final int MAX_TEXT_SCAN_BYTES = 2 * 1024 * 1024;
    private static final Pattern PDF_VERSION_PATTERN = Pattern.compile("%PDF-(\\d+\\.\\d+)");
    private static final Pattern PDF_DATE_PATTERN = Pattern.compile("D:(\\d{4})(\\d{2})(\\d{2})(\\d{2})?(\\d{2})?(\\d{2})?");

    public FileMetadataResult analyze(Path filePath, EvidenceFormat declaredFormat, String expectedSha256) {
        List<ExtractedMetadata> metadata = new ArrayList<>();
        List<DetectedFinding> findings = new ArrayList<>();
        int checksRun = 0;
        int fileRisk = 0;
        int metaRisk = 0;
        String formatVersion = declaredFormat.name();

        // 1. Re-hash evidence on disk to verify integrity against stored SHA-256
        String recomputedHash = computeSha256(filePath);
        boolean hashVerified = recomputedHash != null && recomputedHash.equalsIgnoreCase(expectedSha256);
        checksRun++;
        metadata.add(new ExtractedMetadata("SHA-256 Integrity Check",
                hashVerified ? "Matched original stored hash" : "Hash mismatch detected", !hashVerified));
        if (!hashVerified) {
            fileRisk += 55;
            metaRisk += 40;
            findings.add(new DetectedFinding(
                    FindingSeverity.HIGH,
                    "Evidence hash integrity mismatch",
                    "The recomputed SHA-256 hash does not match the digest recorded during upload. The stored evidence may have been altered.",
                    FindingModule.FILE_FORENSICS,
                    "expected=" + expectedSha256 + ", actual=" + recomputedHash));
        }

        // 2. Read header & bounded bytes for inspection
        byte[] prefix = readPrefix(filePath, MAX_TEXT_SCAN_BYTES);
        long fileSize = safeFileSize(filePath);
        metadata.add(new ExtractedMetadata("File Size (bytes)", String.valueOf(fileSize), false));

        // 3. Magic-byte verification
        String detectedSignature = detectMagicSignature(prefix);
        checksRun++;
        boolean signatureMatches = doesSignatureMatch(declaredFormat, detectedSignature);
        metadata.add(new ExtractedMetadata("Magic Signature", detectedSignature, !signatureMatches));
        if (!signatureMatches) {
            fileRisk += 40;
            metaRisk += 30;
            findings.add(new DetectedFinding(
                    FindingSeverity.HIGH,
                    "File signature does not match extension",
                    "Declared format is " + declaredFormat.name() + ", but file magic bytes indicate " + detectedSignature
                            + ". This can indicate extension spoofing or a corrupted artifact.",
                    FindingModule.FILE_FORENSICS,
                    "declared=" + declaredFormat.name() + ", signature=" + detectedSignature));
        }

        // 4. Format-specific metadata extraction
        switch (declaredFormat) {
            case PDF -> {
                PdfInspection pdf = inspectPdf(prefix, metadata, findings);
                formatVersion = pdf.version != null ? "PDF " + pdf.version : "PDF";
                fileRisk += pdf.fileRisk;
                metaRisk += pdf.metaRisk;
                checksRun += pdf.checks;
            }
            case JPG, PNG -> {
                ImageInspection img = inspectImage(filePath, prefix, declaredFormat, metadata, findings);
                formatVersion = img.version;
                fileRisk += img.fileRisk;
                metaRisk += img.metaRisk;
                checksRun += img.checks;
            }
            case DOCX, ODT, ZIP, APK -> {
                ArchiveInspection arch = inspectZipBased(filePath, declaredFormat, metadata, findings);
                formatVersion = arch.version;
                fileRisk += arch.fileRisk;
                metaRisk += arch.metaRisk;
                checksRun += arch.checks;
            }
            case EML -> {
                formatVersion = "RFC 5322 Email (EML)";
                metadata.add(new ExtractedMetadata("Format Standard", "RFC 5322 / MIME", false));
                checksRun++;
            }
            case EXE -> {
                ExeInspection exe = inspectPeBinary(prefix, metadata, findings);
                formatVersion = exe.version;
                fileRisk += exe.fileRisk;
                metaRisk += exe.metaRisk;
                checksRun += exe.checks;
            }
            case DMP -> {
                boolean mdmp = prefix.length >= 4 && prefix[0] == 'M' && prefix[1] == 'D' && prefix[2] == 'M' && prefix[3] == 'P';
                formatVersion = mdmp ? "Windows Minidump (MDMP)" : "Memory Dump";
                metadata.add(new ExtractedMetadata("Dump Header", mdmp ? "MDMP Signature Valid" : "Non-standard dump header", !mdmp));
                checksRun++;
            }
        }

        if (fileSize < 128 && declaredFormat != EvidenceFormat.EML) {
            fileRisk += 10;
            findings.add(new DetectedFinding(
                    FindingSeverity.LOW,
                    "Unusually small file size",
                    "File is only " + fileSize + " bytes, which is smaller than typical " + declaredFormat.name() + " documents.",
                    FindingModule.FILE_FORENSICS,
                    "sizeBytes=" + fileSize));
            checksRun++;
        }

        return new FileMetadataResult(
                hashVerified,
                recomputedHash,
                formatVersion,
                detectedSignature,
                metadata,
                findings,
                clampScore(fileRisk),
                clampScore(metaRisk),
                checksRun);
    }

    private PdfInspection inspectPdf(byte[] bytes, List<ExtractedMetadata> metadata, List<DetectedFinding> findings) {
        String text = new String(bytes, StandardCharsets.ISO_8859_1);
        int fileRisk = 0;
        int metaRisk = 0;
        int checks = 0;

        String version = null;
        Matcher vm = PDF_VERSION_PATTERN.matcher(text);
        if (vm.find()) {
            version = vm.group(1);
            metadata.add(new ExtractedMetadata("PDF Version", version, false));
        }
        checks++;

        String author = extractPdfInfoField(text, "Author");
        String creator = extractPdfInfoField(text, "Creator");
        String producer = extractPdfInfoField(text, "Producer");
        String title = extractPdfInfoField(text, "Title");
        String creationDateRaw = extractPdfInfoField(text, "CreationDate");
        String modDateRaw = extractPdfInfoField(text, "ModDate");

        if (title != null) metadata.add(new ExtractedMetadata("Title", title, false));
        if (author != null) metadata.add(new ExtractedMetadata("Author", author, false));

        // Check Creator vs Producer mismatch
        boolean toolMismatch = creator != null && producer != null && !toolsLookCompatible(creator, producer);
        if (creator != null) metadata.add(new ExtractedMetadata("Creator", creator, toolMismatch));
        if (producer != null) metadata.add(new ExtractedMetadata("Producer", producer, toolMismatch));
        checks++;
        if (toolMismatch) {
            metaRisk += 28;
            fileRisk += 18;
            findings.add(new DetectedFinding(
                    FindingSeverity.MEDIUM,
                    "Authoring tool differs from PDF producer",
                    "Document metadata indicates it was created with \"" + creator + "\" but last produced/saved by \"" + producer + "\".",
                    FindingModule.FILE_FORENSICS,
                    "Creator=" + creator + "; Producer=" + producer));
        }

        // Check CreationDate vs ModDate
        Instant createdInstant = parsePdfDate(creationDateRaw);
        Instant modInstant = parsePdfDate(modDateRaw);
        boolean dateAnomaly = false;
        if (createdInstant != null && modInstant != null) {
            if (modInstant.isBefore(createdInstant)) {
                dateAnomaly = true;
                metaRisk += 45;
                fileRisk += 35;
                findings.add(new DetectedFinding(
                        FindingSeverity.HIGH,
                        "Impossible metadata timestamp sequence",
                        "PDF modification date (" + modDateRaw + ") precedes creation date (" + creationDateRaw + "), suggesting timestamp tampering.",
                        FindingModule.FILE_FORENSICS,
                        "CreationDate=" + creationDateRaw + "; ModDate=" + modDateRaw));
            } else {
                long daysBetween = ChronoUnit.DAYS.between(createdInstant, modInstant);
                if (daysBetween >= 1) {
                    dateAnomaly = true;
                    metaRisk += 32;
                    fileRisk += 22;
                    findings.add(new DetectedFinding(
                            FindingSeverity.HIGH,
                            "Post-creation modification detected",
                            "PDF modification date is " + daysBetween + " day(s) after the creation date (" + formatInstant(createdInstant)
                                    + " -> " + formatInstant(modInstant) + ").",
                            FindingModule.FILE_FORENSICS,
                            "CreationDate=" + creationDateRaw + "; ModDate=" + modDateRaw));
                }
            }
        }
        if (creationDateRaw != null) {
            metadata.add(new ExtractedMetadata("Created (metadata)",
                    createdInstant != null ? formatInstant(createdInstant) : creationDateRaw, dateAnomaly));
        }
        if (modDateRaw != null) {
            metadata.add(new ExtractedMetadata("Modified (metadata)",
                    modInstant != null ? formatInstant(modInstant) : modDateRaw, dateAnomaly));
        }
        checks++;

        // Incremental save check (multiple %%EOF markers indicate appended revisions)
        int eofCount = countOccurrences(text, "%%EOF");
        boolean multipleRevisions = eofCount > 1;
        metadata.add(new ExtractedMetadata("PDF Revision Markers (%%EOF)", String.valueOf(eofCount), multipleRevisions));
        checks++;
        if (multipleRevisions) {
            metaRisk += 20;
            fileRisk += 15;
            findings.add(new DetectedFinding(
                    FindingSeverity.MEDIUM,
                    "Multiple incremental PDF saves detected",
                    "Found " + eofCount + " %%EOF markers, meaning this PDF was incrementally modified after initial creation.",
                    FindingModule.FILE_FORENSICS,
                    "eofMarkers=" + eofCount));
        }

        // Encryption flag
        boolean encrypted = text.contains("/Encrypt");
        metadata.add(new ExtractedMetadata("Encrypted", encrypted ? "Yes" : "No", encrypted));
        checks++;
        if (encrypted) {
            fileRisk += 10;
            findings.add(new DetectedFinding(
                    FindingSeverity.LOW,
                    "PDF contains encryption dictionary",
                    "Encrypted PDFs can obscure content or restrict automated deep inspection.",
                    FindingModule.FILE_FORENSICS,
                    "/Encrypt dictionary present"));
        }

        return new PdfInspection(version, fileRisk, metaRisk, checks);
    }

    private ImageInspection inspectImage(Path filePath, byte[] bytes, EvidenceFormat format,
                                         List<ExtractedMetadata> metadata, List<DetectedFinding> findings) {
        int fileRisk = 0;
        int metaRisk = 0;
        int checks = 0;
        String version = format.name();

        try (InputStream in = Files.newInputStream(filePath)) {
            BufferedImage img = ImageIO.read(in);
            checks++;
            if (img != null) {
                metadata.add(new ExtractedMetadata("Image Dimensions", img.getWidth() + " x " + img.getHeight() + " px", false));
                metadata.add(new ExtractedMetadata("Color Channels", String.valueOf(img.getColorModel().getNumComponents()), false));
            } else {
                fileRisk += 25;
                findings.add(new DetectedFinding(
                        FindingSeverity.MEDIUM,
                        "Image failed standard decoding",
                        "The image could not be decoded by standard ImageIO decoders; it may be malformed or polyglot.",
                        FindingModule.FILE_FORENSICS,
                        "ImageIO.read returned null"));
            }
        } catch (IOException e) {
            fileRisk += 20;
        }

        String latin = new String(bytes, StandardCharsets.ISO_8859_1);
        boolean hasExif = latin.contains("Exif\0\0");
        boolean hasXmp = latin.contains("http://ns.adobe.com/xap/1.0/");
        metadata.add(new ExtractedMetadata("EXIF Header", hasExif ? "Present" : "Not present", false));
        metadata.add(new ExtractedMetadata("XMP Metadata", hasXmp ? "Present" : "Not present", false));
        checks += 2;

        // Check for common image-editing tool strings in EXIF/XMP/PNG tEXt chunks
        String[] editors = {"Adobe Photoshop", "GIMP", "Canva", "Affinity Photo", "Lightroom", "Pixlr", "Photopea", "Snapseed", "Stable Diffusion", "Midjourney"};
        for (String editor : editors) {
            if (latin.toLowerCase(Locale.ROOT).contains(editor.toLowerCase(Locale.ROOT))) {
                metaRisk += 35;
                fileRisk += 25;
                metadata.add(new ExtractedMetadata("Editing Software Marker", editor, true));
                findings.add(new DetectedFinding(
                        FindingSeverity.MEDIUM,
                        "Image editing or generation software detected",
                        "Metadata contains marker for \"" + editor + "\", indicating the image may have been edited or synthetically generated.",
                        FindingModule.FILE_FORENSICS,
                        "softwareMarker=" + editor));
                break;
            }
        }
        checks++;

        if (format == EvidenceFormat.JPG && !hasExif && !hasXmp) {
            metaRisk += 15;
            metadata.add(new ExtractedMetadata("Camera Metadata", "Stripped or absent", true));
            findings.add(new DetectedFinding(
                    FindingSeverity.LOW,
                    "JPEG lacks EXIF/camera metadata",
                    "Original camera EXIF metadata is absent. Messaging apps strip EXIF routinely, though intentional metadata scrubbing is also possible.",
                    FindingModule.FILE_FORENSICS,
                    "EXIF=absent"));
        }

        if (format == EvidenceFormat.PNG) {
            version = "PNG (ISO/IEC 15948)";
        } else {
            version = hasExif ? "JPEG / EXIF" : "JPEG / JFIF";
        }

        return new ImageInspection(version, fileRisk, metaRisk, checks);
    }

    private ArchiveInspection inspectZipBased(Path filePath, EvidenceFormat format,
                                              List<ExtractedMetadata> metadata, List<DetectedFinding> findings) {
        int fileRisk = 0;
        int metaRisk = 0;
        int checks = 0;
        int entryCount = 0;
        long totalUncompressed = 0;
        String creator = null;
        String lastModifiedBy = null;
        String created = null;
        String modified = null;
        String application = null;

        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(filePath))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null && entryCount < 2000) {
                entryCount++;
                String name = entry.getName();
                long size = entry.getSize();
                if (size > 0) {
                    totalUncompressed += size;
                }
                if ("docProps/core.xml".equalsIgnoreCase(name)) {
                    byte[] xmlBytes = readBounded(zis, 128 * 1024);
                    Document doc = parseXmlSafely(xmlBytes);
                    if (doc != null) {
                        creator = firstTagText(doc, "creator");
                        lastModifiedBy = firstTagText(doc, "lastModifiedBy");
                        created = firstTagText(doc, "created");
                        modified = firstTagText(doc, "modified");
                    }
                } else if ("docProps/app.xml".equalsIgnoreCase(name)) {
                    byte[] xmlBytes = readBounded(zis, 128 * 1024);
                    Document doc = parseXmlSafely(xmlBytes);
                    if (doc != null) {
                        application = firstTagText(doc, "Application");
                    }
                } else if ("meta.xml".equalsIgnoreCase(name) && format == EvidenceFormat.ODT) {
                    byte[] xmlBytes = readBounded(zis, 128 * 1024);
                    Document doc = parseXmlSafely(xmlBytes);
                    if (doc != null) {
                        creator = firstTagText(doc, "initial-creator");
                        lastModifiedBy = firstTagText(doc, "creator");
                        created = firstTagText(doc, "creation-date");
                        modified = firstTagText(doc, "date");
                        application = firstTagText(doc, "generator");
                    }
                }
                zis.closeEntry();
            }
            checks++;
        } catch (IOException e) {
            fileRisk += 25;
            findings.add(new DetectedFinding(
                    FindingSeverity.MEDIUM,
                    "Archive structure could not be fully read",
                    "The ZIP-based container threw an error while reading entries: " + e.getMessage(),
                    FindingModule.FILE_FORENSICS,
                    "zipError=" + e.getMessage()));
        }

        metadata.add(new ExtractedMetadata("Container Entries", String.valueOf(entryCount), false));
        if (totalUncompressed > 0) {
            metadata.add(new ExtractedMetadata("Uncompressed Size (bytes)", String.valueOf(totalUncompressed), false));
        }
        if (application != null) metadata.add(new ExtractedMetadata("Authoring Application", application, false));

        boolean authorMismatch = creator != null && lastModifiedBy != null
                && !creator.trim().equalsIgnoreCase(lastModifiedBy.trim());
        if (creator != null) metadata.add(new ExtractedMetadata("Created By", creator, authorMismatch));
        if (lastModifiedBy != null) metadata.add(new ExtractedMetadata("Last Modified By", lastModifiedBy, authorMismatch));
        if (authorMismatch) {
            metaRisk += 22;
            fileRisk += 15;
            findings.add(new DetectedFinding(
                    FindingSeverity.LOW,
                    "Document modified by a different author",
                    "Original creator (" + creator + ") differs from lastModifiedBy (" + lastModifiedBy + ").",
                    FindingModule.FILE_FORENSICS,
                    "creator=" + creator + "; lastModifiedBy=" + lastModifiedBy));
        }

        boolean dateChanged = created != null && modified != null && !created.equals(modified);
        if (created != null) metadata.add(new ExtractedMetadata("Created (metadata)", created, false));
        if (modified != null) metadata.add(new ExtractedMetadata("Modified (metadata)", modified, dateChanged));
        checks++;

        String version = switch (format) {
            case DOCX -> "Office Open XML (DOCX)";
            case ODT -> "OpenDocument Text (ODT)";
            case APK -> "Android Package (APK)";
            default -> "ZIP Archive";
        };
        return new ArchiveInspection(version, fileRisk, metaRisk, checks);
    }

    private ExeInspection inspectPeBinary(byte[] prefix, List<ExtractedMetadata> metadata, List<DetectedFinding> findings) {
        int fileRisk = 15;
        int metaRisk = 0;
        int checks = 1;
        String version = "Windows Executable (PE)";

        boolean isMz = prefix.length >= 64 && prefix[0] == 'M' && prefix[1] == 'Z';
        if (isMz) {
            int peOffset = (prefix[0x3C] & 0xFF)
                    | ((prefix[0x3D] & 0xFF) << 8)
                    | ((prefix[0x3E] & 0xFF) << 16)
                    | ((prefix[0x3F] & 0xFF) << 24);
            if (peOffset > 0 && peOffset + 24 < prefix.length
                    && prefix[peOffset] == 'P' && prefix[peOffset + 1] == 'E'
                    && prefix[peOffset + 2] == 0 && prefix[peOffset + 3] == 0) {
                int machine = (prefix[peOffset + 4] & 0xFF) | ((prefix[peOffset + 5] & 0xFF) << 8);
                String arch = switch (machine) {
                    case 0x8664 -> "x86-64 (AMD64)";
                    case 0x014c -> "x86 (i386)";
                    case 0xAA64 -> "ARM64";
                    default -> String.format("0x%04X", machine);
                };
                long timestamp = ((long) (prefix[peOffset + 8] & 0xFF))
                        | (((long) (prefix[peOffset + 9] & 0xFF)) << 8)
                        | (((long) (prefix[peOffset + 10] & 0xFF)) << 16)
                        | (((long) (prefix[peOffset + 11] & 0xFF)) << 24);
                version = "PE32/PE32+ (" + arch + ")";
                metadata.add(new ExtractedMetadata("PE Architecture", arch, false));
                if (timestamp > 0) {
                    Instant compiled = Instant.ofEpochSecond(timestamp);
                    boolean futureOrZero = compiled.isAfter(Instant.now().plus(2, ChronoUnit.DAYS));
                    metadata.add(new ExtractedMetadata("PE Compile Timestamp", formatInstant(compiled), futureOrZero));
                    if (futureOrZero) {
                        metaRisk += 30;
                        findings.add(new DetectedFinding(
                                FindingSeverity.MEDIUM,
                                "Anomalous PE compilation timestamp",
                                "The PE header timestamp is in the future (" + formatInstant(compiled) + "), a common timestomping indicator.",
                                FindingModule.FILE_FORENSICS,
                                "peTimestamp=" + timestamp));
                    }
                }
                checks++;
            }
        }
        return new ExeInspection(version, fileRisk, metaRisk, checks);
    }

    private String extractPdfInfoField(String text, String fieldName) {
        // Handles literal strings /FieldName (value)
        Pattern p = Pattern.compile("/" + fieldName + "\\s*\\(([^)]{1,240})\\)");
        Matcher m = p.matcher(text);
        if (m.find()) {
            String raw = m.group(1)
                    .replace("\\(", "(")
                    .replace("\\)", ")")
                    .replace("\\\\", "\\")
                    .trim();
            if (!raw.isEmpty()) {
                return raw;
            }
        }
        return null;
    }

    private Instant parsePdfDate(String raw) {
        if (raw == null) return null;
        Matcher m = PDF_DATE_PATTERN.matcher(raw);
        if (!m.find()) return null;
        try {
            int year = Integer.parseInt(m.group(1));
            int month = Integer.parseInt(m.group(2));
            int day = Integer.parseInt(m.group(3));
            int hour = m.group(4) != null ? Integer.parseInt(m.group(4)) : 0;
            int min = m.group(5) != null ? Integer.parseInt(m.group(5)) : 0;
            int sec = m.group(6) != null ? Integer.parseInt(m.group(6)) : 0;
            return LocalDateTime.of(year, month, day, hour, min, sec).toInstant(ZoneOffset.UTC);
        } catch (Exception e) {
            return null;
        }
    }

    private boolean toolsLookCompatible(String creator, String producer) {
        String c = creator.toLowerCase(Locale.ROOT);
        String p = producer.toLowerCase(Locale.ROOT);
        if (c.equals(p) || c.contains(p) || p.contains(c)) return true;
        String[] families = {"microsoft", "adobe", "libreoffice", "openoffice", "chrome", "skia", "apple", "quartz", "ghostscript", "google", "canva", "latex", "tex"};
        for (String fam : families) {
            if (c.contains(fam) && p.contains(fam)) return true;
        }
        return false;
    }

    public static String detectMagicSignature(byte[] b) {
        if (b == null || b.length < 4) return "EMPTY_OR_SHORT";
        if (startsWith(b, 0x25, 0x50, 0x44, 0x46)) return "PDF (%PDF)";
        if (startsWith(b, 0xFF, 0xD8, 0xFF)) return "JPEG (FF D8 FF)";
        if (startsWith(b, 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)) return "PNG";
        if (startsWith(b, 0x50, 0x4B, 0x03, 0x04) || startsWith(b, 0x50, 0x4B, 0x05, 0x06)) return "ZIP / OOXML / APK (PK)";
        if (startsWith(b, 0x4D, 0x5A)) return "Windows PE Executable (MZ)";
        if (startsWith(b, 0x7F, 0x45, 0x4C, 0x46)) return "Linux ELF Executable";
        if (startsWith(b, 0x4D, 0x44, 0x4D, 0x50)) return "Windows Minidump (MDMP)";
        if (startsWith(b, 0xD0, 0xCF, 0x11, 0xE0)) return "OLE2 Compound Document";
        String head = new String(b, 0, Math.min(b.length, 512), StandardCharsets.ISO_8859_1);
        String headLower = head.toLowerCase(Locale.ROOT);
        if (headLower.contains("from:") || headLower.contains("received:") || headLower.contains("return-path:") || headLower.contains("mime-version:")) {
            return "RFC 5322 Email Text";
        }
        if (headLower.trim().startsWith("<!doctype html") || headLower.trim().startsWith("<html") || headLower.trim().startsWith("<script")) {
            return "HTML / Script Text";
        }
        if (head.startsWith("#!")) {
            return "Unix Shell Script";
        }
        return "Unrecognized Binary / Plain Text";
    }

    private boolean doesSignatureMatch(EvidenceFormat declared, String signature) {
        return switch (declared) {
            case PDF -> signature.startsWith("PDF");
            case JPG -> signature.startsWith("JPEG");
            case PNG -> signature.equals("PNG");
            case ZIP, DOCX, ODT, APK -> signature.startsWith("ZIP");
            case EXE -> signature.startsWith("Windows PE");
            case EML -> signature.startsWith("RFC 5322") || signature.equals("Unrecognized Binary / Plain Text");
            case DMP -> signature.startsWith("Windows Minidump") || signature.equals("Unrecognized Binary / Plain Text");
        };
    }

    private static boolean startsWith(byte[] data, int... bytes) {
        if (data.length < bytes.length) return false;
        for (int i = 0; i < bytes.length; i++) {
            if ((data[i] & 0xFF) != bytes[i]) return false;
        }
        return true;
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) != -1) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    private static Document parseXmlSafely(byte[] xmlBytes) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setNamespaceAware(true);
            return factory.newDocumentBuilder().parse(new ByteArrayInputStream(xmlBytes));
        } catch (Exception e) {
            return null;
        }
    }

    private static String firstTagText(Document doc, String localName) {
        NodeList nodes = doc.getElementsByTagNameNS("*", localName);
        if (nodes.getLength() == 0) {
            nodes = doc.getElementsByTagName(localName);
        }
        if (nodes.getLength() > 0) {
            String val = nodes.item(0).getTextContent();
            return val == null || val.isBlank() ? null : val.trim();
        }
        return null;
    }

    private static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        byte[] buf = new byte[Math.min(8192, maxBytes)];
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        int remaining = maxBytes;
        int read;
        while (remaining > 0 && (read = in.read(buf, 0, Math.min(buf.length, remaining))) != -1) {
            out.write(buf, 0, read);
            remaining -= read;
        }
        return out.toByteArray();
    }

    private static byte[] readPrefix(Path path, int maxBytes) {
        try (InputStream in = Files.newInputStream(path)) {
            return readBounded(in, maxBytes);
        } catch (IOException e) {
            return new byte[0];
        }
    }

    private static long safeFileSize(Path path) {
        try {
            return Files.size(path);
        } catch (IOException e) {
            return 0L;
        }
    }

    private static String computeSha256(Path path) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = new DigestInputStream(Files.newInputStream(path), md)) {
                in.transferTo(java.io.OutputStream.nullOutputStream());
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (Exception e) {
            return null;
        }
    }

    private static final ZoneId JST_ZONE = ZoneId.of("Asia/Tokyo");

    private static String formatInstant(Instant instant) {
        return DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'JST'")
                .withZone(JST_ZONE)
                .format(instant);
    }

    private static int clampScore(int score) {
        return Math.max(0, Math.min(100, score));
    }

    private record PdfInspection(String version, int fileRisk, int metaRisk, int checks) {}
    private record ImageInspection(String version, int fileRisk, int metaRisk, int checks) {}
    private record ArchiveInspection(String version, int fileRisk, int metaRisk, int checks) {}
    private record ExeInspection(String version, int fileRisk, int metaRisk, int checks) {}
}
