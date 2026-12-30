package org.bky.bkysu;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;

/**
 * Small, self-contained ADB host implementation for the on-device loopback
 * transport. It implements only what the app needs: RSA authentication and one
 * shell stream multiplexed over a single connection.
 *
 * No Android classes are used here, so the exact same source is exercised by
 * the host-side integration test before it is packaged into the APK.
 */
final class AdbClient {
    static final int DEFAULT_PORT = 5555;
    private static final int A_CNXN = cmd("CNXN");
    private static final int A_AUTH = cmd("AUTH");
    private static final int A_OPEN = cmd("OPEN");
    private static final int A_OKAY = cmd("OKAY");
    private static final int A_CLSE = cmd("CLSE");
    private static final int A_WRTE = cmd("WRTE");
    private static final int AUTH_TOKEN = 1;
    private static final int AUTH_SIGNATURE = 2;
    private static final int AUTH_VERSION = 0x01000000;
    private static final int MAX_DATA = 262144;
    private static final byte[] SHA1_DIGEST_INFO = new byte[]{
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
            0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14
    };
    private static final Pattern RC = Pattern.compile("__BKYSU_ADB_RC__=(\\d+)__");
    private static final AtomicInteger NEXT_ID = new AtomicInteger(1);

    private AdbClient() {}

    static final class Result {
        final int code;
        final String out;
        final boolean timedOut;

        Result(int code, String out, boolean timedOut) {
            this.code = code;
            this.out = out;
            this.timedOut = timedOut;
        }
    }

    static final class Identity {
        final PrivateKey privateKey;
        final byte[] pkcs8;
        final String publicLine;

        Identity(PrivateKey key, BigInteger modulus, BigInteger publicExponent, byte[] pkcs8) throws Exception {
            if (!(key instanceof RSAPrivateKey)) {
                throw new IllegalArgumentException("ADB identity is not an RSA private key");
            }
            if (modulus.bitLength() != 2048) {
                throw new IllegalArgumentException("ADB identity must be RSA-2048");
            }
            if (!((RSAPrivateKey) key).getModulus().equals(modulus)
                    || ((RSAPrivateKey) key).getPrivateExponent().signum() <= 0) {
                throw new IllegalArgumentException("ADB identity key parameters do not match");
            }
            this.privateKey = key;
            this.pkcs8 = pkcs8.clone();
            this.publicLine = encodePublicKey(modulus, publicExponent);
        }

        static Identity generate() throws Exception {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair pair = generator.generateKeyPair();
            RSAPrivateKey privateKey = (RSAPrivateKey) pair.getPrivate();
            return new Identity(privateKey, privateKey.getModulus(),
                    ((RSAPrivateCrtKey) privateKey).getPublicExponent(), pair.getPrivate().getEncoded());
        }

        static Identity fromPkcs8(byte[] pkcs8) throws Exception {
            PrivateKey privateKey = KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            BigInteger[] parameters = readRsaPublicParameters(pkcs8);
            return new Identity(privateKey, parameters[0], parameters[1], pkcs8);
        }

        /** PKCS#8 PEM form of this private key. */
        String toPem() {
            String body = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(pkcs8);
            return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n";
        }

        /**
         * Reads n and e from the PKCS#8 PrivateKeyInfo without depending on
         * provider-specific RSAPrivateCrtKey implementations. Android's
         * Conscrypt key returned by KeyFactory only exposes RSAPrivateKey.
         */
        private static BigInteger[] readRsaPublicParameters(byte[] der) {
            DerReader outer = new DerReader(der, 0, der.length);
            DerReader info = outer.sequence();
            info.integer(); // version
            info.sequence(); // rsaEncryption AlgorithmIdentifier
            byte[] rsaPrivateKey = info.octets();
            DerReader key = new DerReader(rsaPrivateKey, 0, rsaPrivateKey.length).sequence();
            key.integer(); // RSAPrivateKey version
            BigInteger modulus = key.integer();
            BigInteger publicExponent = key.integer();
            return new BigInteger[]{modulus, publicExponent};
        }

        private static final class DerReader {
            private final byte[] data;
            private int position;
            private final int limit;

            DerReader(byte[] data, int position, int limit) {
                this.data = data;
                this.position = position;
                this.limit = limit;
            }

            private int byteAt() {
                if (position >= limit) throw new IllegalArgumentException("truncated DER");
                return data[position++] & 0xff;
            }

            private DerReader sequence() {
                if (byteAt() != 0x30) throw new IllegalArgumentException("expected DER SEQUENCE");
                int length = length();
                int end = position + length;
                if (end > limit) throw new IllegalArgumentException("DER SEQUENCE exceeds input");
                DerReader result = new DerReader(data, position, end);
                position = end;
                return result;
            }

            private BigInteger integer() {
                if (byteAt() != 0x02) throw new IllegalArgumentException("expected DER INTEGER");
                int length = length();
                if (length == 0 || position + length > limit) {
                    throw new IllegalArgumentException("invalid DER INTEGER");
                }
                byte[] value = new byte[length];
                System.arraycopy(data, position, value, 0, length);
                position += length;
                return new BigInteger(value);
            }

            private byte[] octets() {
                if (byteAt() != 0x04) throw new IllegalArgumentException("expected DER OCTET STRING");
                int length = length();
                if (position + length > limit) throw new IllegalArgumentException("DER OCTET STRING exceeds input");
                byte[] value = new byte[length];
                System.arraycopy(data, position, value, 0, length);
                position += length;
                return value;
            }

            private int length() {
                int first = byteAt();
                if (first < 0x80) return first;
                int count = first & 0x7f;
                if (count == 0 || count > 4) throw new IllegalArgumentException("unsupported DER length");
                int length = 0;
                while (count-- > 0) length = (length << 8) | byteAt();
                if (length < 0) throw new IllegalArgumentException("invalid DER length");
                return length;
            }
        }
    }

    /**
     * Android's public-key file format is not OpenSSH's format. It is a
     * 524-byte little-endian RSAPublicKey: word count (64), Montgomery n0inv,
     * 64 little-endian modulus words, 64 little-endian R^2 mod n words, then
     * the public exponent.
     */
    static String encodePublicKey(BigInteger n, BigInteger r) throws Exception {
        BigInteger publicOnly = new BigInteger(1, n.toByteArray());
        KeyFactory factory = KeyFactory.getInstance("RSA");
        java.security.interfaces.RSAPublicKey pub = (java.security.interfaces.RSAPublicKey)
                factory.generatePublic(new RSAPublicKeySpec(n, r));
        if (!pub.getModulus().equals(publicOnly)) throw new IllegalStateException("RSA public key derivation failed");
        BigInteger mod32 = BigInteger.ONE.shiftLeft(32);
        BigInteger inverse = n.modInverse(mod32);
        BigInteger n0inv = mod32.subtract(inverse).mod(mod32);
        BigInteger rr = BigInteger.ONE.shiftLeft(4096).mod(n);
        ByteBuffer out = ByteBuffer.allocate(524).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(64);
        out.putInt(n0inv.intValue());
        for (int i = 0; i < 64; i++) out.putInt(n.shiftRight(i * 32).intValue());
        for (int i = 0; i < 64; i++) out.putInt(rr.shiftRight(i * 32).intValue());
        out.putInt(r.intValue());
        return Base64.getEncoder().encodeToString(out.array()) + " bkysu@android";
    }

    /** Short colon-separated fingerprint of the public line, six SHA-256 bytes. */
    static String fingerprint(String publicLine) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(publicLine.getBytes(StandardCharsets.UTF_8));
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            if (i > 0) out.append(':');
            out.append(String.format(Locale.US, "%02x", digest[i] & 0xff));
        }
        return out.toString();
    }

    /** Normalizes a stored fingerprint for display. */
    static String fingerprintColon(String hex) {
        if (hex == null) return "";
        String clean = hex.replace(":", "").toLowerCase(Locale.US);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i + 1 < clean.length(); i += 2) {
            if (out.length() > 0) out.append(':');
            out.append(clean, i, i + 2);
        }
        return out.toString();
    }

    /** Signs the already-hashed 20-byte ADB token with PKCS#1 v1.5/SHA-1. */
    static byte[] signToken(Identity identity, byte[] token) throws Exception {
        if (token == null || token.length != 20) throw new IOException("unexpected ADB AUTH token length");
        byte[] digestInfo = new byte[SHA1_DIGEST_INFO.length + token.length];
        System.arraycopy(SHA1_DIGEST_INFO, 0, digestInfo, 0, SHA1_DIGEST_INFO.length);
        System.arraycopy(token, 0, digestInfo, SHA1_DIGEST_INFO.length, token.length);
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, identity.privateKey);
        return cipher.doFinal(digestInfo);
    }

    static Identity load(File file) throws Exception {
        byte[] raw = Files.readAllBytes(file.toPath());
        String text = new String(raw, StandardCharsets.US_ASCII).trim();
        if (text.startsWith("-----BEGIN")) {
            StringBuilder body = new StringBuilder();
            for (String line : text.split("\\r?\\n")) {
                if (!line.startsWith("-----")) body.append(line.trim());
            }
            raw = Base64.getMimeDecoder().decode(body.toString());
        }
        return Identity.fromPkcs8(raw);
    }

    static Identity loadOrCreate(File file) throws Exception {
        if (file.isFile() && file.length() > 0) return load(file);
        Identity made = Identity.generate();
        File parent = file.getParentFile();
        if (parent != null) parent.mkdirs();
        File temp = new File(parent, file.getName() + ".new");
        try (FileOutputStream out = new FileOutputStream(temp)) {
            out.write(made.pkcs8);
            out.getFD().sync();
        }
        try {
            Files.move(temp.toPath(), file.toPath(), java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        } catch (Exception atomicFailed) {
            Files.move(temp.toPath(), file.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        try {
            file.setReadable(false, false);
            file.setReadable(true, true);
            file.setWritable(false, false);
            file.setWritable(true, true);
        } catch (Throwable ignored) {
        }
        return made;
    }

    /**
     * Runs one script through the device's uid-2000 shell service. Output is
     * merged stdout/stderr, CRLF-normalised, and carries the real exit code.
     */
    static Result exec(String host, int port, Identity identity, String script, long timeoutMs)
            throws Exception {
        long deadline = System.nanoTime() + timeoutMs * 1000000L;
        Socket socket = new Socket();
        try {
            int connect = (int) Math.max(200, Math.min(3500, timeoutMs));
            socket.connect(new InetSocketAddress(host, port), connect);
            socket.setTcpNoDelay(true);
            socket.setSoTimeout(Math.max(200, Math.min(5000, (int) timeoutMs)));
            DataInputStream in = new DataInputStream(socket.getInputStream());
            OutputStream out = socket.getOutputStream();
            int version = handshake(in, out, identity, deadline);
            int localId = NEXT_ID.getAndIncrement();
            if (localId <= 0 || localId > 0x7ffffffe) {
                NEXT_ID.compareAndSet(localId + 1, 1);
                localId = NEXT_ID.getAndIncrement();
            }
            String wrapped = "(\n" + script + "\n); __bky_adb_rc=$?; "
                    + "printf '\\n__BKYSU_ADB_RC__=%s__\\n' \"$__bky_adb_rc\"";
            String service = "shell:" + wrapped;
            byte[] open = (service + "\u0000").getBytes(StandardCharsets.UTF_8);
            if (open.length > Math.max(MAX_DATA, version)) throw new IOException("shell request exceeds ADB payload limit");
            writeMessage(out, A_OPEN, localId, 0, open);
            ByteArrayOutputStream collected = new ByteArrayOutputStream();
            int remoteId = 0;
            boolean accepted = false;
            while (true) {
                long remaining = (deadline - System.nanoTime()) / 1000000L;
                if (remaining <= 0) return timeoutResult(collected, timeoutMs, out, localId, remoteId);
                socket.setSoTimeout((int) Math.min(remaining, 1500L));
                Message message;
                try {
                    message = readMessage(in);
                } catch (SocketTimeoutException e) {
                    continue;
                }
                if (message.command == A_OKAY && message.arg1 == localId) {
                    remoteId = message.arg0;
                    accepted = true;
                } else if (message.command == A_WRTE && message.arg1 == localId) {
                    if (remoteId == 0) remoteId = message.arg0;
                    accepted = true;
                    if (message.data.length > 0) collected.write(message.data);
                    writeMessage(out, A_OKAY, localId, message.arg0, new byte[0]);
                    if (collected.size() > 8 * 1024 * 1024) {
                        throw new IOException("ADB shell response exceeded 8 MiB");
                    }
                } else if (message.command == A_CLSE && message.arg1 == localId) {
                    String text = normalise(collected.toByteArray());
                    int code = -1;
                    Matcher matcher = RC.matcher(text);
                    int markerStart = -1;
                    while (matcher.find()) {
                        code = Integer.parseInt(matcher.group(1));
                        markerStart = matcher.start();
                    }
                    if (markerStart >= 0) {
                        text = text.substring(0, markerStart);
                        while (text.endsWith("\n") || text.endsWith("\r")) {
                            text = text.substring(0, text.length() - 1);
                        }
                    } else if (code < 0) {
                        code = accepted ? 255 : 125;
                    }
                    return new Result(code, text, false);
                } else if (message.command == A_AUTH) {
                    throw new IOException("ADB authentication rejected after connect");
                }
            }
        } catch (SocketTimeoutException e) {
            throw new IOException("ADB 连接或握手超时", e);
        } finally {
            try { socket.close(); } catch (Throwable ignored) {}
        }
    }

    private static Result timeoutResult(ByteArrayOutputStream collected, long timeoutMs,
                                        OutputStream out, int localId, int remoteId) {
        try {
            if (remoteId != 0) writeMessage(out, A_CLSE, localId, remoteId, new byte[0]);
        } catch (Throwable ignored) {}
        String text = normalise(collected.toByteArray());
        return new Result(124, text + "\n[local ADB shell still running after " + timeoutMs + " ms]", true);
    }

    private static int handshake(DataInputStream in, OutputStream out, Identity identity, long deadline)
            throws Exception {
        writeMessage(out, A_CNXN, AUTH_VERSION, MAX_DATA, "host::\u0000".getBytes(StandardCharsets.UTF_8));
        int rejectedTokens = 0;
        int lastVersion = AUTH_VERSION;
        while (System.nanoTime() < deadline) {
            Message message;
            try {
                message = readMessage(in);
            } catch (SocketTimeoutException waiting) {
                // While the system authorization dialog is open adbd sends
                // nothing. Keep the socket alive and wait for the user.
                continue;
            }
            if (message.command == A_CNXN) return message.arg0 > 0 ? message.arg0 : lastVersion;
            if (message.command != A_AUTH) continue;
            if (message.arg0 != AUTH_TOKEN) continue;
            if (++rejectedTokens > 8) break;
            byte[] signature = signToken(identity, message.data);
            writeMessage(out, A_AUTH, AUTH_SIGNATURE, 0, signature);
        }
        throw new IOException("ADB 公钥未获授权：请在系统弹窗中允许本机调试授权后重试");
    }

    private static final class Message {
        final int command, arg0, arg1;
        final byte[] data;
        Message(int command, int arg0, int arg1, byte[] data) {
            this.command = command;
            this.arg0 = arg0;
            this.arg1 = arg1;
            this.data = data;
        }
    }

    private static Message readMessage(DataInputStream in) throws IOException {
        byte[] header = new byte[24];
        in.readFully(header);
        ByteBuffer h = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        int command = h.getInt();
        int arg0 = h.getInt();
        int arg1 = h.getInt();
        int length = h.getInt();
        int checksum = h.getInt();
        int magic = h.getInt();
        if (magic != (command ^ 0xffffffff)) throw new IOException("invalid ADB header magic");
        if (length < 0 || length > 8 * 1024 * 1024) throw new IOException("invalid ADB payload length " + length);
        byte[] data = new byte[length];
        in.readFully(data);
        if (command != A_CNXN && command != A_AUTH) {
            int sum = 0;
            for (byte b : data) sum += (b & 0xff);
            if (sum != checksum) throw new IOException("invalid ADB payload checksum");
        }
        return new Message(command, arg0, arg1, data);
    }

    private static void writeMessage(OutputStream out, int command, int arg0, int arg1, byte[] data)
            throws IOException {
        int checksum = 0;
        for (byte b : data) checksum += (b & 0xff);
        ByteBuffer header = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(command).putInt(arg0).putInt(arg1).putInt(data.length)
                .putInt(checksum).putInt(command ^ 0xffffffff);
        synchronized (out) {
            out.write(header.array());
            out.write(data);
            out.flush();
        }
    }

    private static String normalise(byte[] bytes) {
        String text = new String(bytes, StandardCharsets.UTF_8).replace("\r", "");
        return text.replace("\u0000", "");
    }

    private static int cmd(String four) {
        return (four.charAt(0) & 0xff) | ((four.charAt(1) & 0xff) << 8)
                | ((four.charAt(2) & 0xff) << 16) | ((four.charAt(3) & 0xff) << 24);
    }
}
