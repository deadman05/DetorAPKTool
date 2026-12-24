package com.detorlab.apktool.engine;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Detor Built-In Box2D Vehicle Mod Engine (v4.4 Ultra):
 *  - assets/vehicles/badcar_model.json    -> JCB Excavator with Front Mechanical Boom/Scoop + Rear Self-Righting Hydraulic Arm
 *  - assets/vehicles/boringcar_model.json -> Hyper-Speed Supercar (1.85x wheel radius, 18,000 torque, ultra-light, self-righting CoM)
 *  - assets/vehicles/fastbike_model.json  -> Hyper-Rocket Superbike (1.80x wheel radius, 22,000 torque, zero drag, self-righting pitch)
 *  - assets/vehicles/projectcar_model.json -> Turbo Project Car (1.75x wheel radius, 18,000 torque, self-righting CoM)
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
                buildHyperSpeedVehicle(root, 1.48, 1.48, 22000.0, 5.5, 0.48, -0.35);
            } else if (l.equals("assets/vehicles/fastbike_model.json")) {
                buildHyperSpeedVehicle(root, 1.42, 1.42, 26000.0, 5.5, 0.50, -0.32);
            } else if (l.equals("assets/vehicles/projectcar_model.json")) {
                buildHyperSpeedVehicle(root, 1.42, 1.42, 22000.0, 5.2, 0.52, -0.32);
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
        int carCat = 8;
        int wheelMask = 65535;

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
                if (b.has("massData-mass")) b.put("massData-mass", b.optDouble("massData-mass", 1.5) * 0.92);
                if (b.has("massData-I")) b.put("massData-I", b.optDouble("massData-I", 0.5) * 0.65);
                JSONObject com = b.optJSONObject("massData-center");
                if (com != null) com.put("y", com.optDouble("y", 0.0) - 0.35);
                b.put("linearDamping", 0.0);
            }
            JSONArray fix = b.optJSONArray("fixture");
            if (fix != null) {
                for (int k = 0; k < fix.length(); k++) {
                    JSONObject f = fix.getJSONObject(k);
                    if ("chassis".equals(name) && f.has("filter-categoryBits")) {
                        carCat = f.optInt("filter-categoryBits", carCat);
                    }
                    if ("frontWheel".equals(name) && f.has("filter-maskBits")) {
                        wheelMask = f.optInt("filter-maskBits", wheelMask);
                    }
                    if ("frontWheel".equals(name) || "rearWheel".equals(name)) {
                        f.put("friction", 4.2);
                        JSONObject circle = f.optJSONObject("circle");
                        if (circle != null) {
                            circle.put("radius", circle.optDouble("radius", 0.5) * 1.25);
                        }
                    }
                }
            }
        }
        if (chassisIdx < 0) return;

        int armCat = 16;
        int armMask = wheelMask & (~carCat) & (~armCat) & 0xFFFF;
        if (armMask == 0) armMask = 1;

        for (int i = 0; i < joints.length(); i++) {
            JSONObject j = joints.getJSONObject(i);
            if ("wheel".equals(j.optString("type"))) {
                j.put("maxMotorTorque", 9500.0);
                j.put("springFrequency", 4.6);
                j.put("springDampingRatio", 0.78);
            }
        }

        for (int i = 0; i < images.length(); i++) {
            JSONObject im = images.getJSONObject(i);
            String fn = im.optString("file", "").toLowerCase(Locale.US);
            if (fn.contains("chassis")) {
                im.put("file", "Resources/stages/doubleroad/digger_body.png");
                im.put("scale", im.optDouble("scale", 2.0) * 1.18);
            } else if (fn.contains("tire")) {
                im.put("scale", im.optDouble("scale", 1.0) * 1.25);
            }
        }

        int boomIdx = bodies.length();
        double boomX = cx + 2.1, boomY = cy + 0.55;
        bodies.put(makeBoxBody("jcbBoom", boomX, boomY, 0.15, 0.22, 0.18,
                new double[]{-1.2, 1.2, 1.2, -1.2}, new double[]{-0.18, -0.18, 0.18, 0.18},
                armCat, armMask, 2.2, 0.1));

        int bucketIdx = bodies.length();
        double buckX = boomX + 1.35, buckY = boomY - 0.15;
        bodies.put(makeBoxBody("jcbBucket", buckX, buckY, 0.0, 0.18, 0.12,
                new double[]{-0.55, 0.65, 0.55, -0.45}, new double[]{-0.45, -0.35, 0.35, 0.45},
                armCat, armMask, 3.8, 0.1));

        int rearArmIdx = bodies.length();
        double rarmX = cx - 1.55, rarmY = cy + 0.65;
        bodies.put(makeBoxBody("jcbUnstuckArm", rarmX, rarmY, 0.0, 0.18, 0.16,
                new double[]{-1.45, 0.35, 0.35, -1.45}, new double[]{-0.16, -0.16, 0.16, 0.16},
                armCat, armMask, 3.5, 0.15));

        joints.put(makeRevoluteJoint("jcbBoomJoint", chassisIdx, boomIdx, 1.15, 0.55, -1.05, 0.0,
                true, -0.55, 0.85, true, -1.5, 750.0));
        joints.put(makeRevoluteJoint("jcbBucketMotorJoint", boomIdx, bucketIdx, 1.15, 0.0, -0.35, 0.1,
                false, 0, 0, true, -3.6, 950.0));
        joints.put(makeRevoluteJoint("jcbUnstuckMotorJoint", chassisIdx, rearArmIdx, -1.25, 0.65, 0.25, 0.0,
                false, 0, 0, true, -3.0, 1400.0));

        images.put(makeImage("img_jcb_boom", boomIdx, "Resources/stages/doubleroad/digger_shaftBase.png",
                0.0, 0.0, new double[]{-1.3, 1.3, 1.3, -1.3}, new double[]{-0.45, -0.45, 0.45, 0.45}, false, 6, 1.1));
        images.put(makeImage("img_jcb_bucket", bucketIdx, "Resources/stages/doubleroad/digger_bucket.png",
                0.1, 0.0, new double[]{-0.6, 0.7, 0.7, -0.6}, new double[]{-0.55, -0.55, 0.55, 0.55}, false, 7, 1.0));
        images.put(makeImage("img_jcb_unstuck", rearArmIdx, "Resources/stages/doubleroad/digger_shaft.png",
                -0.5, 0.0, new double[]{-1.45, 0.4, 0.4, -1.45}, new double[]{-0.4, -0.4, 0.4, 0.4}, true, 6, 1.0));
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
                        f.put("restitution", 0.03);
                        JSONObject circle = f.optJSONObject("circle");
                        if (circle != null) {
                            circle.put("radius", circle.optDouble("radius", 0.45) * wheelPhysicsScale);
                        }
                    }
                }
            } else if ("chassis".equals(bn)) {
                if (b.has("massData-mass")) b.put("massData-mass", b.optDouble("massData-mass", 1.2) * massMult);
                if (b.has("massData-I")) b.put("massData-I", b.optDouble("massData-I", 0.5) * 0.55);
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
                j.put("springFrequency", 6.2);
                j.put("springDampingRatio", 0.90);
            }
        }

        if (images != null) {
            for (int i = 0; i < images.length(); i++) {
                JSONObject im = images.getJSONObject(i);
                if (im.optString("file", "").toLowerCase(Locale.US).contains("tire")) {
                    im.put("scale", im.optDouble("scale", 1.0) * wheelVisualScale);
                }
            }
        }
    }

    private static JSONObject makeBoxBody(String name, double x, double y, double angle, double mass, double inertia,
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

        JSONObject body = new JSONObject();
        body.put("angle", angle);
        body.put("angularVelocity", 0);
        body.put("awake", true);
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
