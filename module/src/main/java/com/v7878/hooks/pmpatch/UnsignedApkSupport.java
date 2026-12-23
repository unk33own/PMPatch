package com.v7878.hooks.pmpatch;

import static com.v7878.unsafe.Reflection.fieldOffset;
import static com.v7878.unsafe.invoke.EmulatedStackFrame.RETURN_VALUE_IDX;

import android.util.Log;
import static android.os.Build.VERSION.SDK_INT;

import com.v7878.unsafe.AndroidUnsafe;
import com.v7878.unsafe.ClassUtils;
import com.v7878.vmtools.HookTransformer;
import com.v7878.unsafe.invoke.Transformers;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import java.util.List;

final class UnsignedApkSupport {
    private static final int INSTALL_PARSE_FAILED_NO_CERTIFICATES = -103;

    private static final byte[] FALLBACK_CERTIFICATE = Base64.getDecoder().decode(
            "MIIDMDCCAhigAwIBAgIBATANBgkqhkiG9w0BAQsFADAoMSYwJAYDVQQDDB1QTVBhdGNoIFVuc2lnbmVkIEFQSyBmYW" +
            "xsYmFjazAgFw0wMDAxMDEwMDAwMDBaGA8yMTI2MTIzMTIzNTk1OVowKDEmMCQGA1UEAwwdUE1QYXRjaCBVbnNpZ25l" +
            "ZCBBUEsgZmFsbGJhY2swggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCPlUbB0t0R9FMNAdzcn5I3u0cUrS" +
            "+JK8B8XRONX7cF8pva9roxD9gLUcHjFyqzUlMFrETpyoCFdTWl3vfTKUpswbijq+MH5KhwNhG+47IN5XpJI7s1VOs4" +
            "ALZspSXKFdNcRI5Jybm8yfD+0BqFhkG0Z2iw0FGPIRkqb/cZdKGdGGV4gBmzgeaMQnObqOGT2qycr5GSdQgWkVhFuT" +
            "A58lo7NRNGV3iZHr5sD+WoFcjAx2aJjIwKiMDKFIxHsDDUTLi6+jzz/dgskMmeZiww2i79/YwqPZfea7eUKkHLprXD" +
            "3UBQP7WcAqktUryY5C9ubOsiHPP/Br6mUjg+mwgT6nPDAgMBAAGjYzBhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQ" +
            "H/BAQDAgGGMB0GA1UdDgQWBBS+KEkodYjhWeq45HhqNiZ138tTkTAfBgNVHSMEGDAWgBS+KEkodYjhWeq45HhqNiZ1" +
            "38tTkTANBgkqhkiG9w0BAQsFAAOCAQEAZdz1cHvFQyu2LpDTnzlWrEx9Hbx7WoK5K2aDngbZ7r0xE5RImaKO5NAyhJ" +
            "jBplEz0/zNyp1BXmM0k/czJ+VM72KB3gwctdO9mj8iwbvrmy4w7/TKAlCIKe0jmoPN3b7nJ7w9Ll491l4eOlO2km3z" +
            "g3ezRn4pGOXbot+3ZAhUvMzqz51DyssB60EkjpqseRFn6xw09x8tqkmypQ//fJ4uBcbS1CHtZofpR4/Iv0o9Zak8aw" +
            "6jCVh8Qf9H2zJ+MIwRNiKpMXU5IOmfMVBg5ees5ogGGFbKxoevQL9WuaTc7c9QP2Fw+DLybOwrEbcP42Gxfnzdh/N+" +
            "cqr1mhSDUX87lw==");

    private static volatile Fallback sFallback;

    private UnsignedApkSupport() {
    }

    static HookTransformer legacyVerifier() {
        return (original, frame) -> {
            try {
                Transformers.invokeExact(original, frame);
            } catch (Throwable error) {
                if (!isNoCertificatesException(error)
                        || !HTF.isInStack(HookList.PM_INSTALL_STACK)) {
                    throw error;
                }
                try {
                    frame.accessor().setValue(RETURN_VALUE_IDX, fallback().signingDetails);
                    Log.w(Main.TAG, "PMPatch: providing fallback signing metadata for an unsigned APK");
                } catch (Throwable fallbackError) {
                    Log.e(Main.TAG, "PMPatch: could not create fallback signing metadata", fallbackError);
                    throw error;
                }
            }
        };
    }

    static HookTransformer modernVerifier() {
        return (original, frame) -> {
            try {
                Transformers.invokeExact(original, frame);
            } catch (Throwable error) {
                if (!isNoCertificatesException(error)
                        || !HTF.isInStack(HookList.PM_INSTALL_STACK)) {
                    throw error;
                }
                try {
                    injectFallbackResult(frame);
                    Log.w(Main.TAG, "PMPatch: recovered from exception by injecting fallback SigningDetails");
                    return;
                } catch (Throwable fallbackError) {
                    Log.e(Main.TAG, "PMPatch: could not inject fallback after exception", fallbackError);
                    throw error;
                }
            }

            Object result = frame.accessor().getReference(RETURN_VALUE_IDX);
            if (result == null) {
                return;
            }

            try {
                if (!isNoCertificatesResult(result)
                        || !HTF.isInStack(HookList.PM_INSTALL_STACK)) {
                    return;
                }
                injectFallbackResult(frame);
                Log.w(Main.TAG, "PMPatch: providing fallback signing metadata for an unsigned APK");
            } catch (Throwable error) {
                Log.e(Main.TAG, "PMPatch: could not recover unsigned APK parse result", error);
            }
        };
    }

    static HookTransformer legacyCollectCertificates() {
        return (original, frame) -> {
            try {
                Transformers.invokeExact(original, frame);
            } catch (Throwable error) {
                if (!isNoCertificatesException(error)
                        || !HTF.isInStack(HookList.PM_INSTALL_STACK)) {
                    throw error;
                }
                try {
                    Object pkg = frame.accessor().getReference(0);
                    installLegacySigningFields(pkg, fallback());
                    Log.w(Main.TAG, "PMPatch: providing fallback signing metadata for an unsigned APK");
                } catch (Throwable fallbackError) {
                    Log.e(Main.TAG, "PMPatch: could not initialize legacy signing metadata", fallbackError);
                    throw error;
                }
            }
        };
    }

    private static void injectFallbackResult(Object frameObj) throws Throwable {
        com.v7878.unsafe.invoke.EmulatedStackFrame frame =
                (com.v7878.unsafe.invoke.EmulatedStackFrame) frameObj;
        Object input = frame.accessor().getReference(0);
        Class<?> parseInput = ClassUtils.sysClass(
                "android.content.pm.parsing.result.ParseInput");
        Method success = getHiddenMethod(parseInput, "success", Object.class);
        Object recovered = success.invoke(input, fallback().signingDetails);
        frame.accessor().setValue(RETURN_VALUE_IDX, recovered);
    }

    private static void injectFallbackResult(com.v7878.unsafe.invoke.EmulatedStackFrame frame) throws Throwable {
        Object input = frame.accessor().getReference(0);
        Class<?> parseInput = ClassUtils.sysClass(
                "android.content.pm.parsing.result.ParseInput");
        Method success = getHiddenMethod(parseInput, "success", Object.class);
        Object recovered = success.invoke(input, fallback().signingDetails);
        frame.accessor().setValue(RETURN_VALUE_IDX, recovered);
    }

    private static boolean isNoCertificatesResult(Object result) throws Throwable {
        Class<?> parseResult = ClassUtils.sysClass(
                "android.content.pm.parsing.result.ParseResult");
        Method isError = getHiddenMethod(parseResult, "isError");
        if (!Boolean.TRUE.equals(isError.invoke(result))) {
            return false;
        }
        Method getErrorCode = getHiddenMethod(parseResult, "getErrorCode");
        return ((Integer) getErrorCode.invoke(result)) == INSTALL_PARSE_FAILED_NO_CERTIFICATES;
    }

    private static boolean isNoCertificatesException(Throwable error) throws Throwable {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (!cause.getClass().getName().endsWith("PackageParserException")) {
                continue;
            }
            Field field = getHiddenField(cause.getClass(), "error");
            return field != null && AndroidUnsafe.getInt(cause, fieldOffset(field))
                    == INSTALL_PARSE_FAILED_NO_CERTIFICATES;
        }
        return false;
    }

    private static Fallback fallback() throws Throwable {
        Fallback cached = sFallback;
        if (cached != null) {
            return cached;
        }
        synchronized (UnsignedApkSupport.class) {
            cached = sFallback;
            if (cached == null) {
                cached = createFallback();
                sFallback = cached;
            }
        }
        return cached;
    }

    private static Fallback createFallback() throws Throwable {
        Certificate certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(FALLBACK_CERTIFICATE));

        Class<?> signatureClass = ClassUtils.sysClass("android.content.pm.Signature");
        Constructor<?> signatureConstructor = getHiddenConstructor(
                (Class) signatureClass, byte[].class);
        Object signature = signatureConstructor.newInstance((Object) FALLBACK_CERTIFICATE.clone());
        Object signatures = Array.newInstance(signatureClass, 1);
        Array.set(signatures, 0, signature);

        Class<?> detailsClass = ClassUtils.sysClass(SDK_INT >= 33
                ? "android.content.pm.SigningDetails"
                : "android.content.pm.PackageParser$SigningDetails");
        Constructor<?> detailsConstructor = getHiddenConstructor(
                (Class) detailsClass, signatures.getClass(), int.class);
        Object signingDetails = detailsConstructor.newInstance(signatures, 1 /* JAR */);

        Object certificateMatrix = new Certificate[][]{{certificate}};
        Object signingKeys = newSigningKeySet(certificate);
        return new Fallback(signingDetails, signatures, certificateMatrix, signingKeys);
    }

    private static Object newSigningKeySet(Certificate certificate) throws Throwable {
        Class<?> arraySetClass = ClassUtils.sysClass("android.util.ArraySet");
        Object signingKeys = getHiddenConstructor((Class) arraySetClass).newInstance();
        Method add = getHiddenMethod(arraySetClass, "add", Object.class);
        add.invoke(signingKeys, certificate.getPublicKey());
        return signingKeys;
    }

    private static void installLegacySigningFields(Object pkg, Fallback fallback) throws Throwable {
        setObjectField(pkg, "mSignatures", fallback.signatures, true);
        setObjectField(pkg, "mCertificates", fallback.certificates, false);
        setObjectField(pkg, "mSigningKeys", fallback.signingKeys, false);

        Field childrenField = getHiddenField(pkg.getClass(), "childPackages");
        if (childrenField == null) {
            return;
        }
        Object children = AndroidUnsafe.getObject(pkg, fieldOffset(childrenField));
        if (children instanceof List<?> packages) {
            for (Object child : packages) {
                setObjectField(child, "mSignatures", fallback.signatures, true);
                setObjectField(child, "mCertificates", fallback.certificates, false);
                setObjectField(child, "mSigningKeys", fallback.signingKeys, false);
            }
        }
    }

    private static void setObjectField(Object target, String name, Object value, boolean required) {
        Field field = getHiddenField(target.getClass(), name);
        if (field == null) {
            if (required) {
                throw new IllegalStateException("Missing framework field " + name);
            }
            return;
        }
        AndroidUnsafe.putObject(target, fieldOffset(field), value);
    }

    private static Constructor<?> getHiddenConstructor(Class<?> clazz, Class<?>... params)
            throws NoSuchMethodException {
        Constructor<?> c = clazz.getDeclaredConstructor(params);
        c.setAccessible(true);
        return c;
    }

    private static Method getHiddenMethod(Class<?> clazz, String name, Class<?>... params)
            throws NoSuchMethodException {
        Method m = clazz.getDeclaredMethod(name, params);
        m.setAccessible(true);
        return m;
    }

    private static Field getHiddenField(Class<?> clazz, String name) {
        try {
            Field f = clazz.getDeclaredField(name);
            f.setAccessible(true);
            return f;
        } catch (NoSuchFieldException e) {
            return null;
        }
    }

    private static final class Fallback {
        final Object signingDetails;
        final Object signatures;
        final Object certificates;
        final Object signingKeys;

        Fallback(Object signingDetails, Object signatures, Object certificates, Object signingKeys) {
            this.signingDetails = signingDetails;
            this.signatures = signatures;
            this.certificates = certificates;
            this.signingKeys = signingKeys;
        }
    }
}