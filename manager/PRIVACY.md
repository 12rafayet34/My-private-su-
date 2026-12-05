# Privacy / detection notes

এই ফাইলটা শুধু ডকুমেন্টেশন — বিল্ডে কোনো প্রভাব নেই।

## নামকরণ (২০২৬-১২-০৫)
| জিনিস | মান |
|---|---|
| অ্যাপ লেবেল | Tile Blitz |
| applicationId / namespace | `com.acme.tileblitz` |
| ডেমন লাইব্রেরি (APK-তে) | `libtile.so` |
| ইনস্টল করা ডেমন | `/data/adb/.dusk` |
| ওয়ার্কিং ডির | `/data/adb/dusk` |
| মডিউল | `/data/adb/pmods` |
| SELinux ডোমেইন | `u:r:dusk:s0` |
| SELinux ফাইল টাইপ | `u:object_r:dusk_file:s0` |
| deep link | `tbz://` |

## কেন SELinux নাম বদলানো হলো
Duck Detector জাতীয় স্ক্যানার `/proc/self/attr/current`-এ `u:r:ksu:s0` লিখে দেখে
errno 13 (EACCES = context আছে) না 22 (EINVAL = নেই)। placebos (magisk/lsposed)
22 দেয়, তাই `ksu` নাম থাকলে asymmetry তৈরি হয় → "KSU context materialized"।

`dusk`/`dusk_file` নামে ওই asymmetry আর তৈরি হয় না, আর
`untrusted_app → dusk_file:file read` প্রোবও INVALID_CONTEXT ই返回 করে।

## সাইনিং
`repack_apk.py` শুধু v2 ব্লক দিয়ে সাইন করে (v1/v3/v4 বন্ধ) — kernel এর
`apk_sign.c` ঠিক এটাই গ্রহণ করে। keystore অবশ্যই সেইটা হতে হবে যার DER hash
`kernel/Kbuild`-এর `KSU_EXPECTED_HASH` এর সমান।

## যা এখনো চোখে পড়ে (অ্যাপের হাতের বাইরে)
- `/data/adb` ফোল্ডারের অস্তিত্ব (unprivileged অ্যাপ `stat` করতে পারে)
- root session চলাকালীন Play Integrity STRONG ফেল
- টেম্প root শেষে cleanup না করলে `/data/adb/dusk`, `/data/adb/.dusk`, `/data/adb/pmods` থেকে যায়
