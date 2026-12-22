package cc.tmp0.console;

import cc.tmp0.service.CryptoManifestService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Optional;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class CryptoCommand {

    private final CryptoManifestService cryptoManifestService;

    @SuppressWarnings("unchecked")
    @Command(name = {"crypto", "manifest"}, description = "Show global cryptographic configuration", group = "Transparency")
    public String manifest() {
        Map<String, Object> m = cryptoManifestService.getGlobalManifest();

        var sb = new StringBuilder();
        sb.append(header("Crypto Manifest (Global)"));
        sb.append(keyValue("Version:", m.getOrDefault("version", "N/A"), 14));
        sb.append(keyValue("Service:", m.getOrDefault("service", "N/A"), 14));
        sb.append(keyValue("Updated:", dim(String.valueOf(m.getOrDefault("lastUpdated", "N/A"))), 14));

        // E2EE section
        if (m.containsKey("e2ee") && m.get("e2ee") instanceof Map<?, ?> e2ee) {
            sb.append("\n");
            sb.append(subheader("End-to-End Encryption (E2EE)"));
            printMap(sb, (Map<String, Object>) e2ee, 4);
        }

        // At-rest encryption
        if (m.containsKey("atRest") && m.get("atRest") instanceof Map<?, ?> atRest) {
            sb.append("\n");
            sb.append(subheader("At-Rest Encryption"));
            printMap(sb, (Map<String, Object>) atRest, 4);
        }

        // Transparency
        if (m.containsKey("transparency") && m.get("transparency") instanceof Map<?, ?> transparency) {
            sb.append("\n");
            sb.append(subheader("Transparency Features"));
            printMap(sb, (Map<String, Object>) transparency, 4);
        }

        // Zero-knowledge
        if (m.containsKey("zeroKnowledge") && m.get("zeroKnowledge") instanceof Map<?, ?> zk) {
            sb.append("\n");
            sb.append(subheader("Zero-Knowledge Guarantees"));
            printMap(sb, (Map<String, Object>) zk, 4);
        }

        return sb.toString();
    }

    @Command(name = {"crypto", "badge"}, description = "Show crypto badge for a specific file", group = "Transparency")
    public String badge(
            @Option(longName = "id", completionProvider = "fileIdCompletion", shortName = 'i', required = true,
                    description = "File ID") String fileId) {
        Optional<Map<String, Object>> opt = cryptoManifestService.getFileCryptoBadge(fileId);
        if (opt.isEmpty()) {
            return error("File not found: " + fileId);
        }

        Map<String, Object> badge = opt.get();
        var sb = new StringBuilder();
        sb.append(header("Crypto Badge"));
        sb.append(keyValue("File ID:", cyan(String.valueOf(badge.getOrDefault("fileId", "N/A"))), 14));
        sb.append(keyValue("Version:", badge.getOrDefault("version", "N/A"), 14));
        sb.append(keyValue("Time:", dim(String.valueOf(badge.getOrDefault("timestamp", "N/A"))), 14));

        // Encryption details
        if (badge.containsKey("encryption") && badge.get("encryption") instanceof Map<?, ?>) {
            @SuppressWarnings("unchecked")
            Map<String, Object> enc = (Map<String, Object>) badge.get("encryption");
            sb.append("\n");
            sb.append(subheader("Encryption"));
            printMap(sb, enc, 4);
        }

        // Integrity
        if (badge.containsKey("integrity") && badge.get("integrity") instanceof Map<?, ?>) {
            @SuppressWarnings("unchecked")
            Map<String, Object> integrity = (Map<String, Object>) badge.get("integrity");
            sb.append("\n");
            sb.append(subheader("Integrity"));
            printMap(sb, integrity, 4);
        }

        // Security
        if (badge.containsKey("security") && badge.get("security") instanceof Map<?, ?>) {
            @SuppressWarnings("unchecked")
            Map<String, Object> security = (Map<String, Object>) badge.get("security");
            sb.append("\n");
            sb.append(subheader("Security"));
            printMap(sb, security, 4);
        }

        // Badge hash
        if (badge.containsKey("badgeHash")) {
            sb.append("\n");
            sb.append(keyValue("Badge Hash:", dim(String.valueOf(badge.get("badgeHash"))), 14));
        }

        return sb.toString();
    }

    @Command(name = {"crypto", "verify"}, description = "Verify a file's crypto badge hash", group = "Transparency")
    public String cryptoVerify(
            @Option(longName = "id", completionProvider = "fileIdCompletion", shortName = 'i', required = true,
                    description = "File ID") String fileId,
            @Option(longName = "hash", shortName = 'h', required = true,
                    description = "Badge hash to verify") String badgeHash) {
        boolean valid = cryptoManifestService.verifyCryptoBadge(fileId, badgeHash);
        if (valid) {
            return success("Badge verification PASSED for file " + fileId);
        }
        return error("Badge verification FAILED for file " + fileId);
    }

    @SuppressWarnings("unchecked")
    private void printMap(StringBuilder sb, Map<String, Object> map, int indent) {
        String prefix = " ".repeat(indent);
        for (var entry : map.entrySet()) {
            Object val = entry.getValue();
            if (val instanceof Map<?, ?>) {
                sb.append(prefix).append(bold(entry.getKey() + ":")).append("\n");
                printMap(sb, (Map<String, Object>) val, indent + 2);
            } else {
                sb.append(keyValue(entry.getKey() + ":", val, 20));
            }
        }
    }
}
