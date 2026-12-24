# Detor APK Tool v4.4 Ultra

All-in-One Android **Free Shop IAP Engine**, **Built-In JCB Mechanical Arms & Hyper-Speed Vehicle Modder**, **No Flip Control-Freeze + Self-Righting**, Universal Auto-Native ARM64 Hook Engine, Optional Gyro Controls, Dark Card Hook Picker UI, Custom JSON Hook Packs, Side-by-Side Cloner, Anti-Split Merger, SigKill & Pairip-Proof AdShield.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v4.4 Ultra
- **No Flip Control-Freeze + Self-Righting Fix:**
  - Auto-patches `0x62890C` (`onDriverHeadHit -> RET`) and `0x4B47F0` (`setDriverDead -> false`) so flipping upside down NEVER locks Gas/Brake controls.
  - Vehicles receive lowered Center of Gravity + reduced rotational inertia so pressing Gas/Brake smoothly self-rights the car/bike.
- **Built-In 1-Tap Custom Vehicles (`VehicleModEngine` — ZERO Termux/Picker Errors):**
  - Automatically transforms `badcar_model.json` into **JCB Excavator with Front Hydraulic Boom/Scoop + Rear Self-Righting Unstuck Arm**, and turns `boringcar`, `fastbike`, and `projectcar` into **Hyper-Speed Rocket Vehicles** (`1.75x–1.85x` gear radius, `18,000–22,000` torque, zero drag).
- **Free Shop Coin & Gem Purchases (`MOD_FREE_SHOP_PURCHASE`):**
  - Hooks `NewBillingHandle.StartPurchase(String sku)` to invoke `InAppPurchaseStore.addCoins()` / `addGems()` directly — tap any Coin or Gem pack in the Shop to buy it for FREE without Google Play Billing or popup loops.
- **Optional Gyro Tilt Controls:**
  - Optional checkbox in 1-Click tab (`SigKillHook.installOptionalGyro`) maps landscape phone tilt to Gas/Brake.
- **Fixed `Replace Asset` SAF `externalstorage` Error:**
  - Reads SAF URI synchronously while temporary read grant is active + adds direct Local File Path loader fallback.
