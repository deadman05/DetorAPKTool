package com.detorlab.apktool.engine;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Detor Built-In Box2D Vehicle Mod Engine (v4.4.2 Ultra):
 *  - assets/vehicles/badcar_model.json     -> Visible JCB Excavator (digger_body + Front Hydraulic Boom/Scoop + Rear Self-Righting Arm)
 *                                             with required customProperties: useInGame=true & exact Cocos2d-x sprite names!
 *  - assets/vehicles/boringcar_model.json  -> Hyper-Speed Supercar (1.65x synced wheels, 35,000 torque, ultra-light, self-righting CoM)
 *  - assets/vehicles/fastbike_model.json   -> Hyper-Rocket Superbike (1.60x synced wheels, 38,000 torque, zero drag, self-righting pitch)
 *  - assets/vehicles/projectcar_model.json -> Turbo Project Car (1.55x synced wheels, 32,000 torque, self-righting CoM)
 */
public class VehicleModEngine {

    public static boolean isModdableVehicleJson(String entryName) {
        if (entryName == null) return false;
        String l = entryName.toLowerCase(Locale.US);
        return l.equals("assets/vehicles/badcar_model.json")
                || l.equals("assets/vehicles/boringcar_model.json")
                || l.equals("assets/vehicles/fastbike_model.json")
                || l.equals("assets/vehicles/projectcar_model.json");
    }

    public static byte[] transformVehicleJson(String entryName, byte[] origBytes) {
        if (origBytes == null || origBytes.length < 32) return null;
        try {
            String l = entryName.toLowerCase(Locale.US);
            JSONObject root = new JSONObject(new String(origBytes, StandardCharsets.UTF_8));
            if (l.equals("assets/vehicles/badcar_model.json")) {
                buildJcbExcavator(root);
            } else if (l.equals("assets/vehicles/boringcar_model.json")) {
                buildHyperSpeedVehicle(root, 1.65, 1.65, 35000.0, 6.0, 0.42, -0.42);
            } else if (l.equals("assets/vehicles/fastbike_model.json")) {
                buildHyperSpeedVehicle(root, 1.60, 1.60, 38000.0, 6.0, 0.44, -0.38);
            } else if (l.equals("assets/vehicles/projectcar_model.json")) {
                buildHyperSpeedVehicle(root, 1.55, 1.55, 32000.0, 5.5, 0.46, -0.36);
            } else {
                return null;
            }
            return root.toString().getBytes(StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void buildJcbExcavator(JSONObject root) throws Exception {
        JSONArray bodies = root.optJSONArray("body");
        JSONArray joints = root.optJSONArray("joint");
        JSONArray images = root.optJSONArray("image");
        if (bodies == null || joints == null || images == null) return;

        int chassisIdx = -1;
        double cx = 0.0, cy = 0.0;
        // Native HCR vehicle collision filter: cat=8, mask=46022 -> hits ground/obstacles, NEVER hits car/wheels/driver!
        int armCat = 8;
        int armMask = 46022;

        for (int i = 0; i < bodies.length(); i++) {
            JSONObject b = bodies.getJSONObject(i);
            String name = b.optString("name", "");
            if ("chassis".equals(name)) {
                chassisIdx = i;
                JSONObject pos = b.optJSONObject("position");
                if (pos != null) {
                    cx = pos.optDouble("x", 0.0);
                    cy = pos.optDouble("y", 0.0);
                }
                if (b.has("massData-mass")) b.put("massData-mass", b.optDouble("massData-mass", 1.65) * 0.90);
                if (b.has("massData-I")) b.put("massData-I", b.optDouble("massData-I", 0.5) * 0.65);
                JSONObject com = b.optJSONObject("massData-center");
                if (com != null) com.put("y", com.optDouble("y", 0.0) - 0.35);
                b.put("linearDamping", 0.0);
            }
            JSONArray fix = b.optJSONArray("fixture");
            if (fix != null) {
                for (int k = 0; k < fix.length(); k++) {
                    JSONObject f = fix.getJSONObject(k);
                    if ("frontWheel".equals(name) || "rearWheel".equals(name)) {
                        if (f.has("filter-categoryBits")) armCat = f.optInt("filter-categoryBits", armCat);
                        if (f.has("filter-maskBits")) armMask = f.optInt("filter-maskBits", armMask);
                        f.put("friction", 4.8);
                        JSONObject circle = f.optJSONObject("circle");
                        if (circle != null) {
                            circle.put("radius", circle.optDouble("radius", 0.5) * 1.30);
                        }
                    }
                }
            }
        }
        if (chassisIdx < 0) return;

        // Boost JCB wheel drive power & sturdy suspension
        for (int i = 0; i < joints.length(); i++) {
            JSONObject j = joints.getJSONObject(i);
            if ("wheel".equals(j.optString("type"))) {
                j.put("maxMotorTorque", 16000.0);
                j.put("springFrequency", 4.8);
                j.put("springDampingRatio", 0.80);
            }
        }

        // Hide original brown station-wagon chassis (keep entry so C++ "-chassis" lookup never crashes!)
        // Scale tire sprites 1:1 with physics wheels
        for (int i = 0; i < images.length(); i++) {
            JSONObject im = images.getJSONObject(i);
            String imName = im.optString("name", "").toLowerCase(Locale.US);
            if (imName.contains("-chassis")) {
                im.put("opacity", 0.0);
                im.put("scale", 0.001);
            } else if (imName.contains("-tire")) {
                im.put("scale", im.optDouble("scale", 1.08) * 1.30);
                im.put("renderOrder", 3);
            }
        }

        // Attach real Yellow JCB Cab sprite ("stages/doubleroad/digger_body" -> assets/stages/doubleroad/digger_body.png)
        // Flipped horizontally so JCB faces RIGHT (driving direction)!
        images.put(makeImage(
                "stages/doubleroad/digger_body",
                chassisIdx,
                "Resources/stages/doubleroad/digger_body.png",
                0.25, 0.72,
                new double[]{-2.2, 2.7, 2.7, -2.2},
                new double[]{-0.8, -0.8, 2.2, 2.2},
                true, 2, 2.95));

        // 1. Front Hydraulic Boom (with REQUIRED customProperties: useInGame=true!)
        int boomIdx = bodies.length();
        double boomX = cx + 2.95, boomY = cy + 0.55;
        bodies.put(makeInGameBoxBody("jcbBoom", boomX, boomY, 0.12, 0.22, 0.18,
                new double[]{-1.15, 1.15, 1.15, -1.15}, new double[]{-0.20, -0.20, 0.20, 0.20},
                armCat, armMask, 2.4, 0.08));

        // 2. Front Motorized Unstuck Bucket / Claw (with REQUIRED useInGame=true!)
        int bucketIdx = bodies.length();
        double buckX = boomX + 1.45, buckY = boomY - 0.10;
        bodies.put(makeInGameBoxBody("jcbBucket", buckX, buckY, 0.0, 0.18, 0.12,
                new double[]{-0.55, 0.65, 0.55, -0.45}, new double[]{-0.48, -0.38, 0.38, 0.48},
                armCat, armMask, 4.2, 0.08));

        // 3. Rear Self-Righting Hydraulic Unstuck Arm (sweeps & flips JCB back upright whenever flipped/wedged!)
        int rearArmIdx = bodies.length();
        double rarmX = cx - 1.85, rarmY = cy + 0.65;
        bodies.put(makeInGameBoxBody("jcbUnstuckArm", rarmX, rarmY, 0.0, 0.20, 0.16,
                new double[]{-1.55, 0.35, 0.35, -1.55}, new double[]{-0.18, -0.18, 0.18, 0.18},
                armCat, armMask, 3.8, 0.12));

        // Motorized Revolute Joints
        joints.put(makeRevoluteJoint("jcbBoomJoint", chassisIdx, boomIdx, 1.85, 0.55, -1.10, 0.0,
                true, -0.50, 0.70, true, -1.6, 950.0));
        joints.put(makeRevoluteJoint("jcbBucketMotorJoint", boomIdx, bucketIdx, 1.10, 0.0, -0.35, 0.10,
                false, 0, 0, true, -4.0, 1200.0));
        joints.put(makeRevoluteJoint("jcbUnstuckMotorJoint", chassisIdx, rearArmIdx, -1.55, 0.65, 0.30, 0.0,
                false, 0, 0, true, -3.2, 1800.0));

        // Attach real JCB Arm & Bucket sprites using exact Cocos2d-x asset relative names (loader appends .png!)
        images.put(makeImage(
                "stages/doubleroad/digger_shaftBase",
                boomIdx,
                "Resources/stages/doubleroad/digger_shaftBase.png",
                0.0, 0.0,
                new double[]{-1.3, 1.3, 1.3, -1.3}, new double[]{-0.55, -0.55, 0.55, 0.55},
                true, 4, 1.35));
        images.put(makeImage(
                "stages/doubleroad/digger_bucket",
                bucketIdx,
                "Resources/stages/doubleroad/digger_bucket.png",
                0.1, 0.0,
                new double[]{-0.65, 0.75, 0.75, -0.65}, new double[]{-0.6, -0.6, 0.6, 0.6},
                true, 5, 1.25));
        images.put(makeImage(
                "stages/doubleroad/digger_shaft",
                rearArmIdx,
                "Resources/stages/doubleroad/digger_shaft.png",
                -0.6, 0.0,
                new double[]{-1.6, 0.4, 0.4, -1.6}, new double[]{-0.45, -0.45, 0.45, 0.45},
                false, 4, 1.25));
    }

    private static void buildHyperSpeedVehicle(
            JSONObject root,
            double wheelPhysicsScale,
            double wheelVisualScale,
            double maxTorque,
            double gripFriction,
            double massMult,
            double comDropY
    ) throws Exception {
        JSONArray bodies = root.optJSONArray("body");
        JSONArray joints = root.optJSONArray("joint");
        JSONArray images = root.optJSONArray("image");
        if (bodies == null || joints == null) return;

        for (int i = 0; i < bodies.length(); i++) {
            JSONObject b = bodies.getJSONObject(i);
            String bn = b.optString("name", "").toLowerCase(Locale.US);
            b.put("linearDamping", 0.0);
            if (bn.contains("wheel")) {
                b.put("angularDamping", 0.0);
                JSONArray fix = b.optJSONArray("fixture");
                if (fix != null) {
                    for (int k = 0; k < fix.length(); k++) {
                        JSONObject f = fix.getJSONObject(k);
                        f.put("friction", gripFriction);
                        f.put("restitution", 0.02);
                        JSONObject circle = f.optJSONObject("circle");
                        if (circle != null) {
                            circle.put("radius", circle.optDouble("radius", 0.45) * wheelPhysicsScale);
                        }
                    }
                }
            } else if ("chassis".equals(bn)) {
                if (b.has("massData-mass")) b.put("massData-mass", b.optDouble("massData-mass", 1.2) * massMult);
                if (b.has("massData-I")) b.put("massData-I", b.optDouble("massData-I", 0.5) * 0.48);
                JSONObject com = b.optJSONObject("massData-center");
                if (com == null) {
                    com = new JSONObject();
                    com.put("x", 0.0);
                    com.put("y", comDropY);
                    b.put("massData-center", com);
                } else {
                    com.put("y", com.optDouble("y", 0.0) + comDropY);
                }
            }
        }

        for (int i = 0; i < joints.length(); i++) {
            JSONObject j = joints.getJSONObject(i);
            if ("wheel".equals(j.optString("type"))) {
                j.put("maxMotorTorque", maxTorque);
                j.put("springFrequency", 6.5);
                j.put("springDampingRatio", 0.92);
            }
        }

        if (images != null) {
            for (int i = 0; i < images.length(); i++) {
                JSONObject im = images.getJSONObject(i);
                String imName = im.optString("name", "").toLowerCase(Locale.US);
                String imFile = im.optString("file", "").toLowerCase(Locale.US);
                if (imName.contains("tire") || imFile.contains("tire")) {
                    im.put("scale", im.optDouble("scale", 1.0) * wheelVisualScale);
                }
            }
        }
    }

    private static JSONObject makeInGameBoxBody(String name, double x, double y, double angle, double mass, double inertia,
                                                double[] vx, double[] vy, int cat, int mask, double friction, double rest) throws Exception {
        JSONObject polyVerts = new JSONObject();
        polyVerts.put("x", toJsonArray(vx));
        polyVerts.put("y", toJsonArray(vy));
        JSONObject poly = new JSONObject();
        poly.put("vertices", polyVerts);

        JSONObject fix = new JSONObject();
        fix.put("density", 0.25);
        fix.put("filter-categoryBits", cat);
        fix.put("filter-maskBits", mask);
        fix.put("friction", friction);
        fix.put("restitution", rest);
        fix.put("name", name + "Fix");
        fix.put("polygon", poly);

        JSONArray fixArr = new JSONArray();
        fixArr.put(fix);

        JSONObject pos = new JSONObject();
        pos.put("x", x);
        pos.put("y", y);

        // CRITICAL: HCR _model.json loader destroys every body missing customProperties -> useInGame=true!
        JSONObject useInGameProp = new JSONObject();
        useInGameProp.put("bool", true);
        useInGameProp.put("name", "useInGame");
        JSONArray customProps = new JSONArray();
        customProps.put(useInGameProp);

        JSONObject body = new JSONObject();
        body.put("angle", angle);
        body.put("angularVelocity", 0);
        body.put("awake", true);
        body.put("customProperties", customProps);
        body.put("fixture", fixArr);
        body.put("linearVelocity", 0);
        body.put("massData-I", inertia);
        body.put("massData-mass", mass);
        body.put("name", name);
        body.put("position", pos);
        body.put("type", 2);
        return body;
    }

    private static JSONObject makeRevoluteJoint(String name, int bodyA, int bodyB,
                                                double ax, double ay, double bx, double by,
                                                boolean enableLimit, double lo, double hi,
                                                boolean enableMotor, double speed, double torque) throws Exception {
        JSONObject aA = new JSONObject();
        aA.put("x", ax);
        aA.put("y", ay);
        JSONObject aB = new JSONObject();
        aB.put("x", bx);
        aB.put("y", by);

        JSONObject j = new JSONObject();
        j.put("anchorA", aA);
        j.put("anchorB", aB);
        j.put("bodyA", bodyA);
        j.put("bodyB", bodyB);
        j.put("collideConnected", false);
        j.put("enableLimit", enableLimit);
        if (enableLimit) {
            j.put("lowerLimit", lo);
            j.put("upperLimit", hi);
        }
        j.put("enableMotor", enableMotor);
        j.put("maxMotorTorque", torque);
        j.put("motorSpeed", speed);
        j.put("name", name);
        j.put("refAngle", 0);
        j.put("type", "revolute");
        return j;
    }

    private static JSONObject makeImage(String name, int bodyIdx, String file, double cx, double cy,
                                        double[] kx, double[] ky, boolean flip, int renderOrder, double scale) throws Exception {
        JSONObject center = new JSONObject();
        center.put("x", cx);
        center.put("y", cy);
        JSONObject corners = new JSONObject();
        corners.put("x", toJsonArray(kx));
        corners.put("y", toJsonArray(ky));

        JSONObject im = new JSONObject();
        im.put("angle", 0);
        im.put("aspectScale", 1);
        im.put("body", bodyIdx);
        im.put("center", center);
        im.put("corners", corners);
        im.put("file", file);
        im.put("filter", 1);
        im.put("flip", flip);
        im.put("name", name);
        im.put("opacity", 1);
        im.put("renderOrder", renderOrder);
        im.put("scale", scale);
        return im;
    }

    private static JSONArray toJsonArray(double[] arr) throws Exception {
        JSONArray a = new JSONArray();
        for (double v : arr) a.put(v);
        return a;
    }
}
