package com.detorlab.apktool.engine;

import android.content.Context;

import org.jf.dexlib2.DexFileFactory;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.formats.Instruction21c;
import org.jf.dexlib2.iface.instruction.formats.Instruction31c;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.Reference;
import org.jf.dexlib2.iface.reference.StringReference;
import org.jf.dexlib2.iface.value.EncodedValue;
import org.jf.dexlib2.iface.value.StringEncodedValue;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction21c;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction31c;
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference;
import org.jf.dexlib2.immutable.reference.ImmutableStringReference;
import org.jf.dexlib2.immutable.value.ImmutableStringEncodedValue;
import org.jf.dexlib2.rewriter.ClassDefRewriter;
import org.jf.dexlib2.rewriter.DexRewriter;
import org.jf.dexlib2.rewriter.EncodedValueRewriter;
import org.jf.dexlib2.rewriter.InstructionRewriter;
import org.jf.dexlib2.rewriter.MethodReferenceRewriter;
import org.jf.dexlib2.rewriter.Rewriter;
import org.jf.dexlib2.rewriter.RewriterModule;
import org.jf.dexlib2.rewriter.Rewriters;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.InputStream;

/**
 * Customizes the bundled assets/sigkill_hook.dex template for any target APK:
 *  - Embeds original package name & Base64 certificate bytes
 *  - Rewrites SigKillApp's superclass & super-calls to chain into the target's original Application class
 */
public class SigKillInjector {

    public static final String PROXY_APP_CLASS = "com.detorlab.sigkill.SigKillApp";
    private static final String PROXY_APP_DESCRIPTOR = "Lcom/detorlab/sigkill/SigKillApp;";
    private static final String ANDROID_APP_DESCRIPTOR = "Landroid/app/Application;";

    public static void buildCustomizedHookDex(
            Context context,
            String targetPkgName,
            String origSigBase64,
            String origAppClassName,
            File outDexFile
    ) throws Exception {
        final String safePkg = targetPkgName != null ? targetPkgName : "";
        final String safeSig = origSigBase64 != null ? origSigBase64 : "";
        final String customSuperDesc = toDescriptorIfCustom(origAppClassName);

        DexBackedDexFile templateDex;
        try (InputStream is = new BufferedInputStream(context.getAssets().open("sigkill_hook.dex"))) {
            templateDex = DexBackedDexFile.fromInputStream(Opcodes.forApi(30), is);
        }

        DexRewriter rewriter = new DexRewriter(new RewriterModule() {
            @Override
            public Rewriter<ClassDef> getClassDefRewriter(Rewriters rewriters) {
                return new ClassDefRewriter(rewriters) {
                    @Override
                    public ClassDef rewrite(ClassDef classDef) {
                        ClassDef base = super.rewrite(classDef);
                        if (customSuperDesc != null && PROXY_APP_DESCRIPTOR.equals(base.getType())) {
                            return new RewrittenClassDef(classDef) {
                                @Override
                                public String getSuperclass() {
                                    return customSuperDesc;
                                }
                            };
                        }
                        return base;
                    }
                };
            }

            @Override
            public Rewriter<MethodReference> getMethodReferenceRewriter(Rewriters rewriters) {
                return new MethodReferenceRewriter(rewriters) {
                    @Override
                    public MethodReference rewrite(MethodReference ref) {
                        MethodReference base = super.rewrite(ref);
                        if (customSuperDesc != null && ANDROID_APP_DESCRIPTOR.equals(base.getDefiningClass())) {
                            return new ImmutableMethodReference(
                                    customSuperDesc,
                                    base.getName(),
                                    base.getParameterTypes(),
                                    base.getReturnType()
                            );
                        }
                        return base;
                    }
                };
            }

            @Override
            public Rewriter<Instruction> getInstructionRewriter(Rewriters rewriters) {
                return new InstructionRewriter(rewriters) {
                    @Override
                    public Instruction rewrite(Instruction instruction) {
                        if (instruction instanceof ReferenceInstruction) {
                            Reference ref = ((ReferenceInstruction) instruction).getReference();
                            if (ref instanceof StringReference) {
                                String s = ((StringReference) ref).getString();
                                String rep = replacePlaceholder(s, safePkg, safeSig);
                                if (rep != null) {
                                    if (instruction instanceof Instruction21c) {
                                        Instruction21c i21 = (Instruction21c) instruction;
                                        return new ImmutableInstruction21c(
                                                i21.getOpcode(), i21.getRegisterA(),
                                                new ImmutableStringReference(rep));
                                    } else if (instruction instanceof Instruction31c) {
                                        Instruction31c i31 = (Instruction31c) instruction;
                                        return new ImmutableInstruction31c(
                                                i31.getOpcode(), i31.getRegisterA(),
                                                new ImmutableStringReference(rep));
                                    }
                                }
                            }
                        }
                        return super.rewrite(instruction);
                    }
                };
            }

            @Override
            public Rewriter<EncodedValue> getEncodedValueRewriter(Rewriters rewriters) {
                return new EncodedValueRewriter(rewriters) {
                    @Override
                    public EncodedValue rewrite(EncodedValue value) {
                        if (value instanceof StringEncodedValue) {
                            String s = ((StringEncodedValue) value).getValue();
                            String rep = replacePlaceholder(s, safePkg, safeSig);
                            if (rep != null) {
                                return new ImmutableStringEncodedValue(rep);
                            }
                        }
                        return super.rewrite(value);
                    }
                };
            }
        });

        DexFile rewritten = rewriter.getDexFileRewriter().rewrite(templateDex);
        ImmutableDexFile materialized = ImmutableDexFile.of(rewritten);
        DexFileFactory.writeDexFile(outDexFile.getAbsolutePath(), materialized);
    }

    public static String toDescriptorIfCustom(String fullClassName) {
        if (fullClassName == null || fullClassName.trim().isEmpty()) return null;
        String c = fullClassName.trim();
        if ("android.app.Application".equals(c) || PROXY_APP_CLASS.equals(c)) return null;
        return "L" + c.replace('.', '/') + ";";
    }

    private static String replacePlaceholder(String s, String pkg, String sigB64) {
        if ("__DETOR_PKG_NAME__".equals(s)) return pkg;
        if ("__DETOR_ORIG_SIG_B64__".equals(s)) return sigB64;
        return null;
    }
}
