package com.v7878.hooks.pmpatch;

import static android.content.pm.PackageManager.SIGNATURE_MATCH;
import static android.os.Build.VERSION.SDK_INT;
import static com.v7878.hooks.pmpatch.Main.TAG;
import static com.v7878.unsafe.access.AccessLinker.FieldAccessKind.INSTANCE_GETTER;
import static com.v7878.unsafe.invoke.EmulatedStackFrame.RETURN_VALUE_IDX;

import android.util.Log;

import com.v7878.r8.annotations.DoNotOptimize;
import com.v7878.r8.annotations.DoNotShrinkType;
import com.v7878.unsafe.access.AccessLinker;
import com.v7878.unsafe.access.AccessLinker.FieldAccess;
import com.v7878.unsafe.invoke.Transformers;
import com.v7878.vmtools.HookTransformer;
import com.v7878.zygisk.ZygoteLoader;

import java.security.Signature;

public class HookList {
    static final String[] PM_INSTALL_STACK = {
        "collectCertificates",
        "assertApkConsistent",
        "assertPackageConsistent",
        "installPackage",
        "preparePackage",
        "prepareScannedPackage",
        "parseVerityDigest",
        "scanPackage",
        "scanDir",
        "validateApkInstall",
        "commitPackage",
        "replacePackage",
        "verifyIntegrity",
        "verifySigner",
        "verifyV"
    };

    private static boolean booleanProperty(String name) {
        if (BuildConfig.USE_CONFIG) {
            return Boolean.parseBoolean(ZygoteLoader.getProperties()
                    .getOrDefault(name, "true"));
        }
        return true;
    }

    @DoNotShrinkType
    @DoNotOptimize
    private abstract static class AccessI {
        @FieldAccess(kind = INSTANCE_GETTER, klass = "java.security.Signature", name = "state")
        abstract int state(Signature instance);

        static final AccessI INSTANCE = AccessLinker.generateImpl(AccessI.class);
    }

    public static void initCommon(BulkHooker hooks) {
        if (BuildConfig.PATCH_1 && booleanProperty("PATCH_1")) {
            HookTransformer verify_impl = (original, frame) -> {
                HTF.printStackTrace(frame);
                var accessor = frame.accessor();

                Signature thiz = accessor.getReference(0);
                switch (thiz.getAlgorithm().toLowerCase()) {
                    case "rsa-sha1", "sha1withrsa", "sha256withdsa", "sha256withrsa" -> {
                        int state = AccessI.INSTANCE.state(thiz);
                        if (state == 3 /* Signature.VERIFY */) {
                            frame.accessor().setBoolean(RETURN_VALUE_IDX, true);
                            return;
                        }
                    }
                }

                Transformers.invokeExact(original, frame);
            };

            hooks.addExact(verify_impl, "java.security.Signature", "verify", "boolean", "byte[]");
            hooks.addExact(verify_impl, "java.security.Signature", "verify", "boolean", "byte[]", "int", "int");

            hooks.addExact(HTF.TRUE, "com.android.org.conscrypt.OpenSSLSignature", "engineVerify", "boolean", "byte[]");
        }

        if (BuildConfig.PATCH_2 && booleanProperty("PATCH_2")) {
            hooks.addExact(HTF.TRUE, "java.security.MessageDigest", "isEqual", "boolean", "byte[]", "byte[]");
        }
    }

    public static void initSystem(BulkHooker hooks) {
        if (BuildConfig.PATCH_3 && booleanProperty("PATCH_3")) {
            {
                var impl = SDK_INT < 33 ? HTF.TRUE : HTF.constantByStackPrefix(true, new String[]{"installPackagesLI", "preparePackageLI", "preparePackage"}, new String[]{"reconcilePackages"});
                if (SDK_INT >= 28) {
                    // 28 - >>
                    hooks.addAll(impl, "android.content.pm.PackageParser$SigningDetails", "checkCapability");
                }
                if (SDK_INT >= 33) {
                    // 33 - >>
                    hooks.addAll(impl, "android.content.pm.SigningDetails", "checkCapability");
                }
            }

            if (SDK_INT < 33) {
                HookTransformer compare = HTF.constantByStackPrefix(SIGNATURE_MATCH, null, new String[]{"scanPackageLI"});
                if (SDK_INT <= 27) {
                    // 26 - 27
                    hooks.addExact(compare, "com.android.server.pm.PackageManagerService", "compareSignatures", "int", "android.content.pm.Signature[]", "android.content.pm.Signature[]");
                } else {
                    // 28 - >>
                    hooks.addExact(compare, "com.android.server.pm.PackageManagerServiceUtils", "compareSignatures", "int", "android.content.pm.Signature[]", "android.content.pm.Signature[]");
                }
            }

            if (SDK_INT <= 27) {
                // 26 - 27
                hooks.addAll(HTF.NOP, "com.android.server.pm.PackageManagerService", "verifySignaturesLP");
            } else {
                // 28 - >>
                hooks.addAll(HTF.FALSE, "com.android.server.pm.PackageManagerServiceUtils", "verifySignatures");
            }

            if (SDK_INT == 31 || SDK_INT == 32) {
                // 31 - 32
                hooks.addAll(HTF.TRUE, "com.android.server.pm.PackageManagerService", "doesSignatureMatchForPermissions");
            } else if (SDK_INT >= 33) {
                // 33 - >>
                hooks.addAll(HTF.TRUE, "com.android.server.pm.InstallPackageHelper", "doesSignatureMatchForPermissions");
            }

            if (SDK_INT <= 32) {
                // 26 - 32
                hooks.addAll(HTF.NOP, "com.android.server.pm.PackageManagerService", "checkDowngrade");
                // 26 - 32
                //hooks.addAll(HTF.NOP, "com.android.server.pm.PackageManagerService", "assertPackageIsValid");
            } else {
                // 33 - >>
                hooks.addAll(HTF.NOP, "com.android.server.pm.PackageManagerServiceUtils", "checkDowngrade");
                // 33 - >>
                //hooks.addAll(HTF.NOP, "com.android.server.pm.InstallPackageHelper", "assertPackageIsValid");
            }

            if (SDK_INT >= 33) {
                // 33 - >>
                hooks.addAll(HTF.NOP, "com.android.server.pm.ScanPackageUtils", "assertMinSignatureSchemeIsValid");
            }
            if (SDK_INT >= 30) {
                // 30 - >>
                hooks.addAll(HTF.FALSE, "android.util.apk.ApkSignatureVerifier", "getMinimumSignatureSchemeVersionForTargetSdk");
                // 30 - >>
                hooks.addAll(HTF.FALSE, "com.android.apksig.ApkVerifier", "getMinimumSignatureSchemeVersionForTargetSdk");
            }

            switch (SDK_INT) {
                case 26, 27, 28, 29, 30 -> // 26 - 30
                        hooks.addAll(HTF.TRUE, "com.android.server.pm.permission.PermissionManagerService", "hasPrivappWhitelistEntry");
                case 31, 32 -> // 31 - 32
                        hooks.addAll(HTF.TRUE, "com.android.server.pm.permission.PermissionManagerService", "isInSystemConfigPrivAppDenyPermissions");
                case 33 -> // 33
                        hooks.addAll(HTF.TRUE, "com.android.server.pm.permission.PermissionManagerServiceImpl", "isInSystemConfigPrivAppDenyPermissions");
                default -> // 34 - >>
                        hooks.addAll(HTF.TRUE, "com.android.server.pm.permission.PermissionManagerServiceImpl", "getPrivilegedPermissionAllowlistState");
            }
        }

        // ---------------------------------------------------------------
        // PATCH_4 (NEW, UNTESTED): swallow exceptions thrown while the
        // framework is COLLECTING certificates from a completely unsigned
        // APK (INSTALL_PARSE_FAILED_NO_CERTIFICATES / "Attempt to get
        // length of null array"). PATCH_1..3 only neutralize signature
        // *verification*, which runs AFTER this step, so they never fire
        // for a zero-signature APK.
        //
        // This is a sketch, not a verified fix:
        //  - The exact class/overloads of the certificate-collection entry
        //    point differ across SDK 26-36 (PackageParser vs
        //    ParsingPackageUtils vs ApkSignatureVerifier vs apksig's
        //    ApkVerifier/ApkSigningBlockUtils).
        //  - addAll() here matches ALL overloads by method name via regex
        //    (see BulkHooker.addAll), so you do not have to get the exact
        //    signature right - but you DO have to get the class name right
        //    per SDK range, and you must check, on a per-SDK basis, what
        //    the caller does with a null/empty return before assuming
        //    "catch and continue" is actually safe there.
        //  - Swallowing the exception only helps if the caller tolerates
        //    a null/empty result. If it doesn't, you will trade one
        //    exception for an NPE/ClassCastException a few frames further
        //    up - test this on every SDK you ship for.
        //  - This runs in system_server. A bug here can bootloop the
        //    device. Test on an emulator snapshot you can roll back,
        //    never on your only device.
        // ---------------------------------------------------------------
        if (BuildConfig.PATCH_4 && booleanProperty("PATCH_4")) {
            HookTransformer swallow_cert_collection_errors = (original, frame) -> {
                HTF.printStackTrace(frame);
                try {
                    Transformers.invokeExact(original, frame);
                } catch (Throwable th) {
                    Log.w(TAG, "PATCH_4: suppressed exception while collecting certificates", th);
                    var ret = frame.type().returnType();
                    if (ret != void.class) {
                        // Best-effort placeholder. Verify per-SDK whether the
                        // caller null-checks, or whether you need to build a
                        // real (even if empty) SigningDetails/Certificate[][]
                        // instance instead - see the comment block above.
                        frame.accessor().setValue(RETURN_VALUE_IDX, null);
                    }
                }
            };

            if (SDK_INT <= 27) {
                // 26 - 27: certificate collection lives on PackageParser itself.
                hooks.addAll(swallow_cert_collection_errors, "android.content.pm.PackageParser", "collectCertificates");
            } else if (SDK_INT <= 33) {
                // 28 - 33: moved into the dedicated verifier class.
                hooks.addAll(swallow_cert_collection_errors, "android.util.apk.ApkSignatureVerifier", "verify");
            } else {
                // 34 - >>: parsing pipeline was refactored again; confirm the
                // current class name for your target SDK before relying on this.
                hooks.addAll(swallow_cert_collection_errors, "android.content.pm.parsing.ParsingPackageUtils", "getSigningDetails");
                hooks.addAll(swallow_cert_collection_errors, "android.util.apk.ApkSignatureVerifier", "verify");
            }
        }
    }

    public static void initApplication(String package_name, BulkHooker hooks) {
    }
}