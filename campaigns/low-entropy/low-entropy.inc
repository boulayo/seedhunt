# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
# low-entropy.inc - written by make_low_entropy.py: the low-entropy families as a group for another model.
# Use:  include "low-entropy.inc"  at the top level of a model that has a plan called `core`.  See low-entropy.model for what the families are.

passes le_plain
  none 1
end
schemes le_wallet
  bip39 core 1
end
list first4 abandon ability able about
list last4 zebra zero zone zoo

group low-entropy 0.001
  use passes le_plain
  use schemes le_wallet
  rule known 0.12
    phrase 1 abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
    phrase 1 legal winner thank year wave sausage worth useful legal winner thank yellow
    phrase 1 letter advice cage absurd amount doctor acoustic avoid letter advice cage above
    phrase 1 zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong
    phrase 1 ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic
    phrase 1 scheme spot photo card baby mountain device kick cradle pact join borrow
    phrase 1 cat swing flag economy stadium alone churn speed unique patch report train
    phrase 1 vessel ladder alter error federal sibling chat ability sun glass valve picture
    entropy 1 000102030405060708090a0b0c0d0e0f
    entropy 1 0102030405060708090a0b0c0d0e0f10
    entropy 1 0f0e0d0c0b0a09080706050403020100
    entropy 1 100f0e0d0c0b0a090807060504030201
    entropy 1 00112233445566778899aabbccddeeff
    entropy 1 ffeeddccbbaa99887766554433221100
    entropy 1 0123456789abcdef0123456789abcdef
    entropy 1 fedcba9876543210fedcba9876543210
    entropy 1 0123456789abcdeffedcba9876543210
    entropy 1 fedcba98765432100123456789abcdef
    entropy 1 deadbeefdeadbeefdeadbeefdeadbeef
    entropy 1 cafebabecafebabecafebabecafebabe
    entropy 1 0badc0de0badc0de0badc0de0badc0de
    entropy 1 feedfacefeedfacefeedfacefeedface
    entropy 1 12345678123456781234567812345678
    entropy 1 1234567890abcdef1234567890abcdef
    entropy 1 31415926535897932384626433832795
    entropy 1 27182818284590452353602874713526
    entropy 1 243f6a8885a308d313198a2e03707344
    entropy 1 7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f
    entropy 1 80808080808080808080808080808080
  end
  rule repeated-entropy 0.08
    entropy 3 GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG
    entropy 2 GHGHGHGHGHGHGHGHGHGHGHGHGHGHGHGH
    entropy 1 GHIJGHIJGHIJGHIJGHIJGHIJGHIJGHIJ
    entropy 1 GHIJKLGHIJKLGHIJKLGHIJKLGHIJKLGH
  end
  rule one-word 0.08
    phrase 1 * * =2 =2 =2 =2 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 * =3 =3 =3 =3 =3 =3 =3 =3 =3
    phrase 1 * =1 =1 * =4 =4 =4 =4 =4 =4 =4 =4
    phrase 1 * =1 =1 =1 * =5 =5 =5 =5 =5 =5 =5
    phrase 1 * =1 =1 =1 =1 * =6 =6 =6 =6 =6 =6
    phrase 1 * =1 =1 =1 =1 =1 * =7 =7 =7 =7 =7
    phrase 1 * =1 =1 =1 =1 =1 =1 * =8 =8 =8 =8
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 * =9 =9 =9
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 =1 * =10 =10
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 =1 =1 * =11
    phrase 3 * =1 =1 =1 =1 =1 =1 =1 =1 =1 =1 *
    phrase 1 * * =1 =1 =1 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 * =1 =1 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 * =1 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 * =1 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 * =1 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 * =1 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 * =1 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 * =1 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 =1 * =1 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 =1 =1 * =1
  end
  rule small-number 0.08
    entropy 4 0000000000000000000000000000????
    entropy 4 ????0000000000000000000000000000
    entropy 3 00000000000000000000000000??????
    entropy 3 ??????00000000000000000000000000
    entropy 2 000000000000000000000000????????
    entropy 2 ????????000000000000000000000000
    entropy 2 ffffffffffffffffffffffffffff????
    entropy 2 ????ffffffffffffffffffffffffffff
    entropy 1 ffffffffffffffffffffffffff??????
    entropy 1 ??????ffffffffffffffffffffffffff
  end
  rule two-bytes 0.06
    entropy 1 ??00??00000000000000000000000000
    entropy 1 ??0000??000000000000000000000000
    entropy 1 ??000000??0000000000000000000000
    entropy 1 ??00000000??00000000000000000000
    entropy 1 ??0000000000??000000000000000000
    entropy 1 ??000000000000??0000000000000000
    entropy 1 ??00000000000000??00000000000000
    entropy 1 ??0000000000000000??000000000000
    entropy 1 ??000000000000000000??0000000000
    entropy 1 ??00000000000000000000??00000000
    entropy 1 ??0000000000000000000000??000000
    entropy 1 ??000000000000000000000000??0000
    entropy 1 ??00000000000000000000000000??00
    entropy 1 ??0000000000000000000000000000??
    entropy 1 00????00000000000000000000000000
    entropy 1 00??00??000000000000000000000000
    entropy 1 00??0000??0000000000000000000000
    entropy 1 00??000000??00000000000000000000
    entropy 1 00??00000000??000000000000000000
    entropy 1 00??0000000000??0000000000000000
    entropy 1 00??000000000000??00000000000000
    entropy 1 00??00000000000000??000000000000
    entropy 1 00??0000000000000000??0000000000
    entropy 1 00??000000000000000000??00000000
    entropy 1 00??00000000000000000000??000000
    entropy 1 00??0000000000000000000000??0000
    entropy 1 00??000000000000000000000000??00
    entropy 1 00??00000000000000000000000000??
    entropy 1 0000????000000000000000000000000
    entropy 1 0000??00??0000000000000000000000
    entropy 1 0000??0000??00000000000000000000
    entropy 1 0000??000000??000000000000000000
    entropy 1 0000??00000000??0000000000000000
    entropy 1 0000??0000000000??00000000000000
    entropy 1 0000??000000000000??000000000000
    entropy 1 0000??00000000000000??0000000000
    entropy 1 0000??0000000000000000??00000000
    entropy 1 0000??000000000000000000??000000
    entropy 1 0000??00000000000000000000??0000
    entropy 1 0000??0000000000000000000000??00
    entropy 1 0000??000000000000000000000000??
    entropy 1 000000????0000000000000000000000
    entropy 1 000000??00??00000000000000000000
    entropy 1 000000??0000??000000000000000000
    entropy 1 000000??000000??0000000000000000
    entropy 1 000000??00000000??00000000000000
    entropy 1 000000??0000000000??000000000000
    entropy 1 000000??000000000000??0000000000
    entropy 1 000000??00000000000000??00000000
    entropy 1 000000??0000000000000000??000000
    entropy 1 000000??000000000000000000??0000
    entropy 1 000000??00000000000000000000??00
    entropy 1 000000??0000000000000000000000??
    entropy 1 00000000????00000000000000000000
    entropy 1 00000000??00??000000000000000000
    entropy 1 00000000??0000??0000000000000000
    entropy 1 00000000??000000??00000000000000
    entropy 1 00000000??00000000??000000000000
    entropy 1 00000000??0000000000??0000000000
    entropy 1 00000000??000000000000??00000000
    entropy 1 00000000??00000000000000??000000
    entropy 1 00000000??0000000000000000??0000
    entropy 1 00000000??000000000000000000??00
    entropy 1 00000000??00000000000000000000??
    entropy 1 0000000000????000000000000000000
    entropy 1 0000000000??00??0000000000000000
    entropy 1 0000000000??0000??00000000000000
    entropy 1 0000000000??000000??000000000000
    entropy 1 0000000000??00000000??0000000000
    entropy 1 0000000000??0000000000??00000000
    entropy 1 0000000000??000000000000??000000
    entropy 1 0000000000??00000000000000??0000
    entropy 1 0000000000??0000000000000000??00
    entropy 1 0000000000??000000000000000000??
    entropy 1 000000000000????0000000000000000
    entropy 1 000000000000??00??00000000000000
    entropy 1 000000000000??0000??000000000000
    entropy 1 000000000000??000000??0000000000
    entropy 1 000000000000??00000000??00000000
    entropy 1 000000000000??0000000000??000000
    entropy 1 000000000000??000000000000??0000
    entropy 1 000000000000??00000000000000??00
    entropy 1 000000000000??0000000000000000??
    entropy 1 00000000000000????00000000000000
    entropy 1 00000000000000??00??000000000000
    entropy 1 00000000000000??0000??0000000000
    entropy 1 00000000000000??000000??00000000
    entropy 1 00000000000000??00000000??000000
    entropy 1 00000000000000??0000000000??0000
    entropy 1 00000000000000??000000000000??00
    entropy 1 00000000000000??00000000000000??
    entropy 1 0000000000000000????000000000000
    entropy 1 0000000000000000??00??0000000000
    entropy 1 0000000000000000??0000??00000000
    entropy 1 0000000000000000??000000??000000
    entropy 1 0000000000000000??00000000??0000
    entropy 1 0000000000000000??0000000000??00
    entropy 1 0000000000000000??000000000000??
    entropy 1 000000000000000000????0000000000
    entropy 1 000000000000000000??00??00000000
    entropy 1 000000000000000000??0000??000000
    entropy 1 000000000000000000??000000??0000
    entropy 1 000000000000000000??00000000??00
    entropy 1 000000000000000000??0000000000??
    entropy 1 00000000000000000000????00000000
    entropy 1 00000000000000000000??00??000000
    entropy 1 00000000000000000000??0000??0000
    entropy 1 00000000000000000000??000000??00
    entropy 1 00000000000000000000??00000000??
    entropy 1 0000000000000000000000????000000
    entropy 1 0000000000000000000000??00??0000
    entropy 1 0000000000000000000000??0000??00
    entropy 1 0000000000000000000000??000000??
    entropy 1 000000000000000000000000????0000
    entropy 1 000000000000000000000000??00??00
    entropy 1 000000000000000000000000??0000??
    entropy 1 00000000000000000000000000????00
    entropy 1 00000000000000000000000000??00??
    entropy 1 ??ff??ffffffffffffffffffffffffff
    entropy 1 ??ffff??ffffffffffffffffffffffff
    entropy 1 ??ffffff??ffffffffffffffffffffff
    entropy 1 ??ffffffff??ffffffffffffffffffff
    entropy 1 ??ffffffffff??ffffffffffffffffff
    entropy 1 ??ffffffffffff??ffffffffffffffff
    entropy 1 ??ffffffffffffff??ffffffffffffff
    entropy 1 ??ffffffffffffffff??ffffffffffff
    entropy 1 ??ffffffffffffffffff??ffffffffff
    entropy 1 ??ffffffffffffffffffff??ffffffff
    entropy 1 ??ffffffffffffffffffffff??ffffff
    entropy 1 ??ffffffffffffffffffffffff??ffff
    entropy 1 ??ffffffffffffffffffffffffff??ff
    entropy 1 ??ffffffffffffffffffffffffffff??
    entropy 1 ff????ffffffffffffffffffffffffff
    entropy 1 ff??ff??ffffffffffffffffffffffff
    entropy 1 ff??ffff??ffffffffffffffffffffff
    entropy 1 ff??ffffff??ffffffffffffffffffff
    entropy 1 ff??ffffffff??ffffffffffffffffff
    entropy 1 ff??ffffffffff??ffffffffffffffff
    entropy 1 ff??ffffffffffff??ffffffffffffff
    entropy 1 ff??ffffffffffffff??ffffffffffff
    entropy 1 ff??ffffffffffffffff??ffffffffff
    entropy 1 ff??ffffffffffffffffff??ffffffff
    entropy 1 ff??ffffffffffffffffffff??ffffff
    entropy 1 ff??ffffffffffffffffffffff??ffff
    entropy 1 ff??ffffffffffffffffffffffff??ff
    entropy 1 ff??ffffffffffffffffffffffffff??
    entropy 1 ffff????ffffffffffffffffffffffff
    entropy 1 ffff??ff??ffffffffffffffffffffff
    entropy 1 ffff??ffff??ffffffffffffffffffff
    entropy 1 ffff??ffffff??ffffffffffffffffff
    entropy 1 ffff??ffffffff??ffffffffffffffff
    entropy 1 ffff??ffffffffff??ffffffffffffff
    entropy 1 ffff??ffffffffffff??ffffffffffff
    entropy 1 ffff??ffffffffffffff??ffffffffff
    entropy 1 ffff??ffffffffffffffff??ffffffff
    entropy 1 ffff??ffffffffffffffffff??ffffff
    entropy 1 ffff??ffffffffffffffffffff??ffff
    entropy 1 ffff??ffffffffffffffffffffff??ff
    entropy 1 ffff??ffffffffffffffffffffffff??
    entropy 1 ffffff????ffffffffffffffffffffff
    entropy 1 ffffff??ff??ffffffffffffffffffff
    entropy 1 ffffff??ffff??ffffffffffffffffff
    entropy 1 ffffff??ffffff??ffffffffffffffff
    entropy 1 ffffff??ffffffff??ffffffffffffff
    entropy 1 ffffff??ffffffffff??ffffffffffff
    entropy 1 ffffff??ffffffffffff??ffffffffff
    entropy 1 ffffff??ffffffffffffff??ffffffff
    entropy 1 ffffff??ffffffffffffffff??ffffff
    entropy 1 ffffff??ffffffffffffffffff??ffff
    entropy 1 ffffff??ffffffffffffffffffff??ff
    entropy 1 ffffff??ffffffffffffffffffffff??
    entropy 1 ffffffff????ffffffffffffffffffff
    entropy 1 ffffffff??ff??ffffffffffffffffff
    entropy 1 ffffffff??ffff??ffffffffffffffff
    entropy 1 ffffffff??ffffff??ffffffffffffff
    entropy 1 ffffffff??ffffffff??ffffffffffff
    entropy 1 ffffffff??ffffffffff??ffffffffff
    entropy 1 ffffffff??ffffffffffff??ffffffff
    entropy 1 ffffffff??ffffffffffffff??ffffff
    entropy 1 ffffffff??ffffffffffffffff??ffff
    entropy 1 ffffffff??ffffffffffffffffff??ff
    entropy 1 ffffffff??ffffffffffffffffffff??
    entropy 1 ffffffffff????ffffffffffffffffff
    entropy 1 ffffffffff??ff??ffffffffffffffff
    entropy 1 ffffffffff??ffff??ffffffffffffff
    entropy 1 ffffffffff??ffffff??ffffffffffff
    entropy 1 ffffffffff??ffffffff??ffffffffff
    entropy 1 ffffffffff??ffffffffff??ffffffff
    entropy 1 ffffffffff??ffffffffffff??ffffff
    entropy 1 ffffffffff??ffffffffffffff??ffff
    entropy 1 ffffffffff??ffffffffffffffff??ff
    entropy 1 ffffffffff??ffffffffffffffffff??
    entropy 1 ffffffffffff????ffffffffffffffff
    entropy 1 ffffffffffff??ff??ffffffffffffff
    entropy 1 ffffffffffff??ffff??ffffffffffff
    entropy 1 ffffffffffff??ffffff??ffffffffff
    entropy 1 ffffffffffff??ffffffff??ffffffff
    entropy 1 ffffffffffff??ffffffffff??ffffff
    entropy 1 ffffffffffff??ffffffffffff??ffff
    entropy 1 ffffffffffff??ffffffffffffff??ff
    entropy 1 ffffffffffff??ffffffffffffffff??
    entropy 1 ffffffffffffff????ffffffffffffff
    entropy 1 ffffffffffffff??ff??ffffffffffff
    entropy 1 ffffffffffffff??ffff??ffffffffff
    entropy 1 ffffffffffffff??ffffff??ffffffff
    entropy 1 ffffffffffffff??ffffffff??ffffff
    entropy 1 ffffffffffffff??ffffffffff??ffff
    entropy 1 ffffffffffffff??ffffffffffff??ff
    entropy 1 ffffffffffffff??ffffffffffffff??
    entropy 1 ffffffffffffffff????ffffffffffff
    entropy 1 ffffffffffffffff??ff??ffffffffff
    entropy 1 ffffffffffffffff??ffff??ffffffff
    entropy 1 ffffffffffffffff??ffffff??ffffff
    entropy 1 ffffffffffffffff??ffffffff??ffff
    entropy 1 ffffffffffffffff??ffffffffff??ff
    entropy 1 ffffffffffffffff??ffffffffffff??
    entropy 1 ffffffffffffffffff????ffffffffff
    entropy 1 ffffffffffffffffff??ff??ffffffff
    entropy 1 ffffffffffffffffff??ffff??ffffff
    entropy 1 ffffffffffffffffff??ffffff??ffff
    entropy 1 ffffffffffffffffff??ffffffff??ff
    entropy 1 ffffffffffffffffff??ffffffffff??
    entropy 1 ffffffffffffffffffff????ffffffff
    entropy 1 ffffffffffffffffffff??ff??ffffff
    entropy 1 ffffffffffffffffffff??ffff??ffff
    entropy 1 ffffffffffffffffffff??ffffff??ff
    entropy 1 ffffffffffffffffffff??ffffffff??
    entropy 1 ffffffffffffffffffffff????ffffff
    entropy 1 ffffffffffffffffffffff??ff??ffff
    entropy 1 ffffffffffffffffffffff??ffff??ff
    entropy 1 ffffffffffffffffffffff??ffffff??
    entropy 1 ffffffffffffffffffffffff????ffff
    entropy 1 ffffffffffffffffffffffff??ff??ff
    entropy 1 ffffffffffffffffffffffff??ffff??
    entropy 1 ffffffffffffffffffffffffff????ff
    entropy 1 ffffffffffffffffffffffffff??ff??
  end
  rule first-words 0.04
    phrase 1 @first4 @first4 @first4 @first4 @first4 @first4 @first4 @first4 @first4 @first4 @first4 @first4
    phrase 1 @last4 @last4 @last4 @last4 @last4 @last4 @last4 @last4 @last4 @last4 @last4 @last4
  end
  rule two-words 0.06
    phrase 1 * * =2 =1 =1 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * * =1 =2 =1 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 * =3 =1 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * * =2 =2 =1 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * * =1 =1 =2 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 * =1 =3 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * * =2 =1 =2 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 * =4 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * * =1 =2 =2 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 * =3 =3 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * * =2 =2 =2 =1 =1 =1 =1 =1 =1 =1
    phrase 1 * * =1 =1 =1 =2 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 * =1 =1 =3 =1 =1 =1 =1 =1 =1
    phrase 1 * * =2 =1 =1 =2 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 * =1 =4 =1 =1 =1 =1 =1 =1
    phrase 1 * * =1 =2 =1 =2 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 * =3 =1 =3 =1 =1 =1 =1 =1 =1
    phrase 1 * * =2 =2 =1 =2 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 * =5 =1 =1 =1 =1 =1 =1
    phrase 1 * * =1 =1 =2 =2 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 * =1 =3 =3 =1 =1 =1 =1 =1 =1
    phrase 1 * * =2 =1 =2 =2 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 * =4 =4 =1 =1 =1 =1 =1 =1
    phrase 1 * * =1 =2 =2 =2 =1 =1 =1 =1 =1 =1
    phrase 1 * =1 * =3 =3 =3 =1 =1 =1 =1 =1 =1
    phrase 1 * * =2 =2 =2 =2 =1 =1 =1 =1 =1 =1
    phrase 1 * * =1 =1 =1 =1 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 * =1 =1 =1 =3 =1 =1 =1 =1 =1
    phrase 1 * * =2 =1 =1 =1 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 * =1 =1 =4 =1 =1 =1 =1 =1
    phrase 1 * * =1 =2 =1 =1 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 * =3 =1 =1 =3 =1 =1 =1 =1 =1
    phrase 1 * * =2 =2 =1 =1 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 * =1 =5 =1 =1 =1 =1 =1
    phrase 1 * * =1 =1 =2 =1 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 * =1 =3 =1 =3 =1 =1 =1 =1 =1
    phrase 1 * * =2 =1 =2 =1 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 * =4 =1 =4 =1 =1 =1 =1 =1
    phrase 1 * * =1 =2 =2 =1 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 * =3 =3 =1 =3 =1 =1 =1 =1 =1
    phrase 1 * * =2 =2 =2 =1 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 * =6 =1 =1 =1 =1 =1
    phrase 1 * * =1 =1 =1 =2 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 * =1 =1 =3 =3 =1 =1 =1 =1 =1
    phrase 1 * * =2 =1 =1 =2 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 * =1 =4 =4 =1 =1 =1 =1 =1
    phrase 1 * * =1 =2 =1 =2 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 * =3 =1 =3 =3 =1 =1 =1 =1 =1
    phrase 1 * * =2 =2 =1 =2 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 * =5 =5 =1 =1 =1 =1 =1
    phrase 1 * * =1 =1 =2 =2 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 * =1 =3 =3 =3 =1 =1 =1 =1 =1
    phrase 1 * * =2 =1 =2 =2 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 =1 * =4 =4 =4 =1 =1 =1 =1 =1
    phrase 1 * * =1 =2 =2 =2 =2 =1 =1 =1 =1 =1
    phrase 1 * =1 * =3 =3 =3 =3 =1 =1 =1 =1 =1
    phrase 1 * * =2 =2 =2 =2 =2 =1 =1 =1 =1 =1
    phrase 1 * * =1 =1 =1 =1 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 * =1 =1 =1 =1 =3 =1 =1 =1 =1
    phrase 1 * * =2 =1 =1 =1 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 * =1 =1 =1 =4 =1 =1 =1 =1
    phrase 1 * * =1 =2 =1 =1 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 * =3 =1 =1 =1 =3 =1 =1 =1 =1
    phrase 1 * * =2 =2 =1 =1 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 * =1 =1 =5 =1 =1 =1 =1
    phrase 1 * * =1 =1 =2 =1 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 * =1 =3 =1 =1 =3 =1 =1 =1 =1
    phrase 1 * * =2 =1 =2 =1 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 * =4 =1 =1 =4 =1 =1 =1 =1
    phrase 1 * * =1 =2 =2 =1 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 * =3 =3 =1 =1 =3 =1 =1 =1 =1
    phrase 1 * * =2 =2 =2 =1 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 * =1 =6 =1 =1 =1 =1
    phrase 1 * * =1 =1 =1 =2 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 * =1 =1 =3 =1 =3 =1 =1 =1 =1
    phrase 1 * * =2 =1 =1 =2 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 * =1 =4 =1 =4 =1 =1 =1 =1
    phrase 1 * * =1 =2 =1 =2 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 * =3 =1 =3 =1 =3 =1 =1 =1 =1
    phrase 1 * * =2 =2 =1 =2 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 * =5 =1 =5 =1 =1 =1 =1
    phrase 1 * * =1 =1 =2 =2 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 * =1 =3 =3 =1 =3 =1 =1 =1 =1
    phrase 1 * * =2 =1 =2 =2 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 * =4 =4 =1 =4 =1 =1 =1 =1
    phrase 1 * * =1 =2 =2 =2 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 * =3 =3 =3 =1 =3 =1 =1 =1 =1
    phrase 1 * * =2 =2 =2 =2 =1 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 * =7 =1 =1 =1 =1
    phrase 1 * * =1 =1 =1 =1 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 * =1 =1 =1 =3 =3 =1 =1 =1 =1
    phrase 1 * * =2 =1 =1 =1 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 * =1 =1 =4 =4 =1 =1 =1 =1
    phrase 1 * * =1 =2 =1 =1 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 * =3 =1 =1 =3 =3 =1 =1 =1 =1
    phrase 1 * * =2 =2 =1 =1 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 * =1 =5 =5 =1 =1 =1 =1
    phrase 1 * * =1 =1 =2 =1 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 * =1 =3 =1 =3 =3 =1 =1 =1 =1
    phrase 1 * * =2 =1 =2 =1 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 * =4 =1 =4 =4 =1 =1 =1 =1
    phrase 1 * * =1 =2 =2 =1 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 * =3 =3 =1 =3 =3 =1 =1 =1 =1
    phrase 1 * * =2 =2 =2 =1 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 * =6 =6 =1 =1 =1 =1
    phrase 1 * * =1 =1 =1 =2 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 * =1 =1 =3 =3 =3 =1 =1 =1 =1
    phrase 1 * * =2 =1 =1 =2 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 * =1 =4 =4 =4 =1 =1 =1 =1
    phrase 1 * * =1 =2 =1 =2 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 * =3 =1 =3 =3 =3 =1 =1 =1 =1
    phrase 1 * * =2 =2 =1 =2 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 =1 * =5 =5 =5 =1 =1 =1 =1
    phrase 1 * * =1 =1 =2 =2 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 * =1 =3 =3 =3 =3 =1 =1 =1 =1
    phrase 1 * * =2 =1 =2 =2 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 =1 * =4 =4 =4 =4 =1 =1 =1 =1
    phrase 1 * * =1 =2 =2 =2 =2 =2 =1 =1 =1 =1
    phrase 1 * =1 * =3 =3 =3 =3 =3 =1 =1 =1 =1
    phrase 1 * * =2 =2 =2 =2 =2 =2 =1 =1 =1 =1
    phrase 1 * * =1 =1 =1 =1 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 * =1 =1 =1 =1 =1 =3 =1 =1 =1
    phrase 1 * * =2 =1 =1 =1 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 * =1 =1 =1 =1 =4 =1 =1 =1
    phrase 1 * * =1 =2 =1 =1 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 * =3 =1 =1 =1 =1 =3 =1 =1 =1
    phrase 1 * * =2 =2 =1 =1 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 * =1 =1 =1 =5 =1 =1 =1
    phrase 1 * * =1 =1 =2 =1 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 * =1 =3 =1 =1 =1 =3 =1 =1 =1
    phrase 1 * * =2 =1 =2 =1 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 * =4 =1 =1 =1 =4 =1 =1 =1
    phrase 1 * * =1 =2 =2 =1 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 * =3 =3 =1 =1 =1 =3 =1 =1 =1
    phrase 1 * * =2 =2 =2 =1 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 * =1 =1 =6 =1 =1 =1
    phrase 1 * * =1 =1 =1 =2 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 * =1 =1 =3 =1 =1 =3 =1 =1 =1
    phrase 1 * * =2 =1 =1 =2 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 * =1 =4 =1 =1 =4 =1 =1 =1
    phrase 1 * * =1 =2 =1 =2 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 * =3 =1 =3 =1 =1 =3 =1 =1 =1
    phrase 1 * * =2 =2 =1 =2 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 * =5 =1 =1 =5 =1 =1 =1
    phrase 1 * * =1 =1 =2 =2 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 * =1 =3 =3 =1 =1 =3 =1 =1 =1
    phrase 1 * * =2 =1 =2 =2 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 * =4 =4 =1 =1 =4 =1 =1 =1
    phrase 1 * * =1 =2 =2 =2 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 * =3 =3 =3 =1 =1 =3 =1 =1 =1
    phrase 1 * * =2 =2 =2 =2 =1 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 * =1 =7 =1 =1 =1
    phrase 1 * * =1 =1 =1 =1 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 * =1 =1 =1 =3 =1 =3 =1 =1 =1
    phrase 1 * * =2 =1 =1 =1 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 * =1 =1 =4 =1 =4 =1 =1 =1
    phrase 1 * * =1 =2 =1 =1 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 * =3 =1 =1 =3 =1 =3 =1 =1 =1
    phrase 1 * * =2 =2 =1 =1 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 * =1 =5 =1 =5 =1 =1 =1
    phrase 1 * * =1 =1 =2 =1 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 * =1 =3 =1 =3 =1 =3 =1 =1 =1
    phrase 1 * * =2 =1 =2 =1 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 * =4 =1 =4 =1 =4 =1 =1 =1
    phrase 1 * * =1 =2 =2 =1 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 * =3 =3 =1 =3 =1 =3 =1 =1 =1
    phrase 1 * * =2 =2 =2 =1 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 * =6 =1 =6 =1 =1 =1
    phrase 1 * * =1 =1 =1 =2 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 * =1 =1 =3 =3 =1 =3 =1 =1 =1
    phrase 1 * * =2 =1 =1 =2 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 * =1 =4 =4 =1 =4 =1 =1 =1
    phrase 1 * * =1 =2 =1 =2 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 * =3 =1 =3 =3 =1 =3 =1 =1 =1
    phrase 1 * * =2 =2 =1 =2 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 * =5 =5 =1 =5 =1 =1 =1
    phrase 1 * * =1 =1 =2 =2 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 * =1 =3 =3 =3 =1 =3 =1 =1 =1
    phrase 1 * * =2 =1 =2 =2 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 * =4 =4 =4 =1 =4 =1 =1 =1
    phrase 1 * * =1 =2 =2 =2 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 * =3 =3 =3 =3 =1 =3 =1 =1 =1
    phrase 1 * * =2 =2 =2 =2 =2 =1 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 * =8 =1 =1 =1
    phrase 1 * * =1 =1 =1 =1 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 * =1 =1 =1 =1 =3 =3 =1 =1 =1
    phrase 1 * * =2 =1 =1 =1 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 * =1 =1 =1 =4 =4 =1 =1 =1
    phrase 1 * * =1 =2 =1 =1 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 * =3 =1 =1 =1 =3 =3 =1 =1 =1
    phrase 1 * * =2 =2 =1 =1 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 * =1 =1 =5 =5 =1 =1 =1
    phrase 1 * * =1 =1 =2 =1 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 * =1 =3 =1 =1 =3 =3 =1 =1 =1
    phrase 1 * * =2 =1 =2 =1 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 * =4 =1 =1 =4 =4 =1 =1 =1
    phrase 1 * * =1 =2 =2 =1 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 * =3 =3 =1 =1 =3 =3 =1 =1 =1
    phrase 1 * * =2 =2 =2 =1 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 * =1 =6 =6 =1 =1 =1
    phrase 1 * * =1 =1 =1 =2 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 * =1 =1 =3 =1 =3 =3 =1 =1 =1
    phrase 1 * * =2 =1 =1 =2 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 * =1 =4 =1 =4 =4 =1 =1 =1
    phrase 1 * * =1 =2 =1 =2 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 * =3 =1 =3 =1 =3 =3 =1 =1 =1
    phrase 1 * * =2 =2 =1 =2 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 * =5 =1 =5 =5 =1 =1 =1
    phrase 1 * * =1 =1 =2 =2 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 * =1 =3 =3 =1 =3 =3 =1 =1 =1
    phrase 1 * * =2 =1 =2 =2 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 * =4 =4 =1 =4 =4 =1 =1 =1
    phrase 1 * * =1 =2 =2 =2 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 * =3 =3 =3 =1 =3 =3 =1 =1 =1
    phrase 1 * * =2 =2 =2 =2 =1 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 * =7 =7 =1 =1 =1
    phrase 1 * * =1 =1 =1 =1 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 * =1 =1 =1 =3 =3 =3 =1 =1 =1
    phrase 1 * * =2 =1 =1 =1 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 * =1 =1 =4 =4 =4 =1 =1 =1
    phrase 1 * * =1 =2 =1 =1 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 * =3 =1 =1 =3 =3 =3 =1 =1 =1
    phrase 1 * * =2 =2 =1 =1 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 * =1 =5 =5 =5 =1 =1 =1
    phrase 1 * * =1 =1 =2 =1 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 * =1 =3 =1 =3 =3 =3 =1 =1 =1
    phrase 1 * * =2 =1 =2 =1 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 * =4 =1 =4 =4 =4 =1 =1 =1
    phrase 1 * * =1 =2 =2 =1 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 * =3 =3 =1 =3 =3 =3 =1 =1 =1
    phrase 1 * * =2 =2 =2 =1 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 =1 * =6 =6 =6 =1 =1 =1
    phrase 1 * * =1 =1 =1 =2 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 * =1 =1 =3 =3 =3 =3 =1 =1 =1
    phrase 1 * * =2 =1 =1 =2 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 * =1 =4 =4 =4 =4 =1 =1 =1
    phrase 1 * * =1 =2 =1 =2 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 * =3 =1 =3 =3 =3 =3 =1 =1 =1
    phrase 1 * * =2 =2 =1 =2 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 =1 * =5 =5 =5 =5 =1 =1 =1
    phrase 1 * * =1 =1 =2 =2 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 * =1 =3 =3 =3 =3 =3 =1 =1 =1
    phrase 1 * * =2 =1 =2 =2 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 =1 * =4 =4 =4 =4 =4 =1 =1 =1
    phrase 1 * * =1 =2 =2 =2 =2 =2 =2 =1 =1 =1
    phrase 1 * =1 * =3 =3 =3 =3 =3 =3 =1 =1 =1
    phrase 1 * * =2 =2 =2 =2 =2 =2 =2 =1 =1 =1
    phrase 1 * * =1 =1 =1 =1 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 * =1 =1 =1 =1 =1 =1 =3 =1 =1
    phrase 1 * * =2 =1 =1 =1 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 * =1 =1 =1 =1 =1 =4 =1 =1
    phrase 1 * * =1 =2 =1 =1 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 * =3 =1 =1 =1 =1 =1 =3 =1 =1
    phrase 1 * * =2 =2 =1 =1 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 * =1 =1 =1 =1 =5 =1 =1
    phrase 1 * * =1 =1 =2 =1 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 * =1 =3 =1 =1 =1 =1 =3 =1 =1
    phrase 1 * * =2 =1 =2 =1 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 * =4 =1 =1 =1 =1 =4 =1 =1
    phrase 1 * * =1 =2 =2 =1 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 * =3 =3 =1 =1 =1 =1 =3 =1 =1
    phrase 1 * * =2 =2 =2 =1 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 * =1 =1 =1 =6 =1 =1
    phrase 1 * * =1 =1 =1 =2 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 * =1 =1 =3 =1 =1 =1 =3 =1 =1
    phrase 1 * * =2 =1 =1 =2 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 * =1 =4 =1 =1 =1 =4 =1 =1
    phrase 1 * * =1 =2 =1 =2 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 * =3 =1 =3 =1 =1 =1 =3 =1 =1
    phrase 1 * * =2 =2 =1 =2 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 * =5 =1 =1 =1 =5 =1 =1
    phrase 1 * * =1 =1 =2 =2 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 * =1 =3 =3 =1 =1 =1 =3 =1 =1
    phrase 1 * * =2 =1 =2 =2 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 * =4 =4 =1 =1 =1 =4 =1 =1
    phrase 1 * * =1 =2 =2 =2 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 * =3 =3 =3 =1 =1 =1 =3 =1 =1
    phrase 1 * * =2 =2 =2 =2 =1 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 * =1 =1 =7 =1 =1
    phrase 1 * * =1 =1 =1 =1 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 * =1 =1 =1 =3 =1 =1 =3 =1 =1
    phrase 1 * * =2 =1 =1 =1 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 * =1 =1 =4 =1 =1 =4 =1 =1
    phrase 1 * * =1 =2 =1 =1 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 * =3 =1 =1 =3 =1 =1 =3 =1 =1
    phrase 1 * * =2 =2 =1 =1 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 * =1 =5 =1 =1 =5 =1 =1
    phrase 1 * * =1 =1 =2 =1 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 * =1 =3 =1 =3 =1 =1 =3 =1 =1
    phrase 1 * * =2 =1 =2 =1 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 * =4 =1 =4 =1 =1 =4 =1 =1
    phrase 1 * * =1 =2 =2 =1 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 * =3 =3 =1 =3 =1 =1 =3 =1 =1
    phrase 1 * * =2 =2 =2 =1 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 * =6 =1 =1 =6 =1 =1
    phrase 1 * * =1 =1 =1 =2 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 * =1 =1 =3 =3 =1 =1 =3 =1 =1
    phrase 1 * * =2 =1 =1 =2 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 * =1 =4 =4 =1 =1 =4 =1 =1
    phrase 1 * * =1 =2 =1 =2 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 * =3 =1 =3 =3 =1 =1 =3 =1 =1
    phrase 1 * * =2 =2 =1 =2 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 * =5 =5 =1 =1 =5 =1 =1
    phrase 1 * * =1 =1 =2 =2 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 * =1 =3 =3 =3 =1 =1 =3 =1 =1
    phrase 1 * * =2 =1 =2 =2 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 * =4 =4 =4 =1 =1 =4 =1 =1
    phrase 1 * * =1 =2 =2 =2 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 * =3 =3 =3 =3 =1 =1 =3 =1 =1
    phrase 1 * * =2 =2 =2 =2 =2 =1 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 * =1 =8 =1 =1
    phrase 1 * * =1 =1 =1 =1 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 * =1 =1 =1 =1 =3 =1 =3 =1 =1
    phrase 1 * * =2 =1 =1 =1 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 * =1 =1 =1 =4 =1 =4 =1 =1
    phrase 1 * * =1 =2 =1 =1 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 * =3 =1 =1 =1 =3 =1 =3 =1 =1
    phrase 1 * * =2 =2 =1 =1 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 * =1 =1 =5 =1 =5 =1 =1
    phrase 1 * * =1 =1 =2 =1 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 * =1 =3 =1 =1 =3 =1 =3 =1 =1
    phrase 1 * * =2 =1 =2 =1 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 * =4 =1 =1 =4 =1 =4 =1 =1
    phrase 1 * * =1 =2 =2 =1 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 * =3 =3 =1 =1 =3 =1 =3 =1 =1
    phrase 1 * * =2 =2 =2 =1 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 * =1 =6 =1 =6 =1 =1
    phrase 1 * * =1 =1 =1 =2 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 * =1 =1 =3 =1 =3 =1 =3 =1 =1
    phrase 1 * * =2 =1 =1 =2 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 * =1 =4 =1 =4 =1 =4 =1 =1
    phrase 1 * * =1 =2 =1 =2 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 * =3 =1 =3 =1 =3 =1 =3 =1 =1
    phrase 1 * * =2 =2 =1 =2 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 * =5 =1 =5 =1 =5 =1 =1
    phrase 1 * * =1 =1 =2 =2 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 * =1 =3 =3 =1 =3 =1 =3 =1 =1
    phrase 1 * * =2 =1 =2 =2 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 * =4 =4 =1 =4 =1 =4 =1 =1
    phrase 1 * * =1 =2 =2 =2 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 * =3 =3 =3 =1 =3 =1 =3 =1 =1
    phrase 1 * * =2 =2 =2 =2 =1 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 * =7 =1 =7 =1 =1
    phrase 1 * * =1 =1 =1 =1 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 * =1 =1 =1 =3 =3 =1 =3 =1 =1
    phrase 1 * * =2 =1 =1 =1 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 * =1 =1 =4 =4 =1 =4 =1 =1
    phrase 1 * * =1 =2 =1 =1 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 * =3 =1 =1 =3 =3 =1 =3 =1 =1
    phrase 1 * * =2 =2 =1 =1 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 * =1 =5 =5 =1 =5 =1 =1
    phrase 1 * * =1 =1 =2 =1 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 * =1 =3 =1 =3 =3 =1 =3 =1 =1
    phrase 1 * * =2 =1 =2 =1 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 * =4 =1 =4 =4 =1 =4 =1 =1
    phrase 1 * * =1 =2 =2 =1 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 * =3 =3 =1 =3 =3 =1 =3 =1 =1
    phrase 1 * * =2 =2 =2 =1 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 * =6 =6 =1 =6 =1 =1
    phrase 1 * * =1 =1 =1 =2 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 * =1 =1 =3 =3 =3 =1 =3 =1 =1
    phrase 1 * * =2 =1 =1 =2 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 * =1 =4 =4 =4 =1 =4 =1 =1
    phrase 1 * * =1 =2 =1 =2 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 * =3 =1 =3 =3 =3 =1 =3 =1 =1
    phrase 1 * * =2 =2 =1 =2 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 * =5 =5 =5 =1 =5 =1 =1
    phrase 1 * * =1 =1 =2 =2 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 * =1 =3 =3 =3 =3 =1 =3 =1 =1
    phrase 1 * * =2 =1 =2 =2 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 * =4 =4 =4 =4 =1 =4 =1 =1
    phrase 1 * * =1 =2 =2 =2 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 * =3 =3 =3 =3 =3 =1 =3 =1 =1
    phrase 1 * * =2 =2 =2 =2 =2 =2 =1 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 * =9 =1 =1
    phrase 1 * * =1 =1 =1 =1 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 * =1 =1 =1 =1 =1 =3 =3 =1 =1
    phrase 1 * * =2 =1 =1 =1 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 * =1 =1 =1 =1 =4 =4 =1 =1
    phrase 1 * * =1 =2 =1 =1 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 * =3 =1 =1 =1 =1 =3 =3 =1 =1
    phrase 1 * * =2 =2 =1 =1 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 * =1 =1 =1 =5 =5 =1 =1
    phrase 1 * * =1 =1 =2 =1 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 * =1 =3 =1 =1 =1 =3 =3 =1 =1
    phrase 1 * * =2 =1 =2 =1 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 * =4 =1 =1 =1 =4 =4 =1 =1
    phrase 1 * * =1 =2 =2 =1 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 * =3 =3 =1 =1 =1 =3 =3 =1 =1
    phrase 1 * * =2 =2 =2 =1 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 * =1 =1 =6 =6 =1 =1
    phrase 1 * * =1 =1 =1 =2 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 * =1 =1 =3 =1 =1 =3 =3 =1 =1
    phrase 1 * * =2 =1 =1 =2 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 * =1 =4 =1 =1 =4 =4 =1 =1
    phrase 1 * * =1 =2 =1 =2 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 * =3 =1 =3 =1 =1 =3 =3 =1 =1
    phrase 1 * * =2 =2 =1 =2 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 * =5 =1 =1 =5 =5 =1 =1
    phrase 1 * * =1 =1 =2 =2 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 * =1 =3 =3 =1 =1 =3 =3 =1 =1
    phrase 1 * * =2 =1 =2 =2 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 * =4 =4 =1 =1 =4 =4 =1 =1
    phrase 1 * * =1 =2 =2 =2 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 * =3 =3 =3 =1 =1 =3 =3 =1 =1
    phrase 1 * * =2 =2 =2 =2 =1 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 * =1 =7 =7 =1 =1
    phrase 1 * * =1 =1 =1 =1 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 * =1 =1 =1 =3 =1 =3 =3 =1 =1
    phrase 1 * * =2 =1 =1 =1 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 * =1 =1 =4 =1 =4 =4 =1 =1
    phrase 1 * * =1 =2 =1 =1 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 * =3 =1 =1 =3 =1 =3 =3 =1 =1
    phrase 1 * * =2 =2 =1 =1 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 * =1 =5 =1 =5 =5 =1 =1
    phrase 1 * * =1 =1 =2 =1 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 * =1 =3 =1 =3 =1 =3 =3 =1 =1
    phrase 1 * * =2 =1 =2 =1 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 * =4 =1 =4 =1 =4 =4 =1 =1
    phrase 1 * * =1 =2 =2 =1 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 * =3 =3 =1 =3 =1 =3 =3 =1 =1
    phrase 1 * * =2 =2 =2 =1 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 * =6 =1 =6 =6 =1 =1
    phrase 1 * * =1 =1 =1 =2 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 * =1 =1 =3 =3 =1 =3 =3 =1 =1
    phrase 1 * * =2 =1 =1 =2 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 * =1 =4 =4 =1 =4 =4 =1 =1
    phrase 1 * * =1 =2 =1 =2 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 * =3 =1 =3 =3 =1 =3 =3 =1 =1
    phrase 1 * * =2 =2 =1 =2 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 * =5 =5 =1 =5 =5 =1 =1
    phrase 1 * * =1 =1 =2 =2 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 * =1 =3 =3 =3 =1 =3 =3 =1 =1
    phrase 1 * * =2 =1 =2 =2 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 * =4 =4 =4 =1 =4 =4 =1 =1
    phrase 1 * * =1 =2 =2 =2 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 * =3 =3 =3 =3 =1 =3 =3 =1 =1
    phrase 1 * * =2 =2 =2 =2 =2 =1 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 * =8 =8 =1 =1
    phrase 1 * * =1 =1 =1 =1 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 * =1 =1 =1 =1 =3 =3 =3 =1 =1
    phrase 1 * * =2 =1 =1 =1 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 * =1 =1 =1 =4 =4 =4 =1 =1
    phrase 1 * * =1 =2 =1 =1 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 * =3 =1 =1 =1 =3 =3 =3 =1 =1
    phrase 1 * * =2 =2 =1 =1 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 * =1 =1 =5 =5 =5 =1 =1
    phrase 1 * * =1 =1 =2 =1 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 * =1 =3 =1 =1 =3 =3 =3 =1 =1
    phrase 1 * * =2 =1 =2 =1 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 * =4 =1 =1 =4 =4 =4 =1 =1
    phrase 1 * * =1 =2 =2 =1 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 * =3 =3 =1 =1 =3 =3 =3 =1 =1
    phrase 1 * * =2 =2 =2 =1 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 * =1 =6 =6 =6 =1 =1
    phrase 1 * * =1 =1 =1 =2 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 * =1 =1 =3 =1 =3 =3 =3 =1 =1
    phrase 1 * * =2 =1 =1 =2 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 * =1 =4 =1 =4 =4 =4 =1 =1
    phrase 1 * * =1 =2 =1 =2 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 * =3 =1 =3 =1 =3 =3 =3 =1 =1
    phrase 1 * * =2 =2 =1 =2 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 * =5 =1 =5 =5 =5 =1 =1
    phrase 1 * * =1 =1 =2 =2 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 * =1 =3 =3 =1 =3 =3 =3 =1 =1
    phrase 1 * * =2 =1 =2 =2 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 * =4 =4 =1 =4 =4 =4 =1 =1
    phrase 1 * * =1 =2 =2 =2 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 * =3 =3 =3 =1 =3 =3 =3 =1 =1
    phrase 1 * * =2 =2 =2 =2 =1 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 =1 * =7 =7 =7 =1 =1
    phrase 1 * * =1 =1 =1 =1 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 * =1 =1 =1 =3 =3 =3 =3 =1 =1
    phrase 1 * * =2 =1 =1 =1 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 * =1 =1 =4 =4 =4 =4 =1 =1
    phrase 1 * * =1 =2 =1 =1 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 * =3 =1 =1 =3 =3 =3 =3 =1 =1
    phrase 1 * * =2 =2 =1 =1 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 * =1 =5 =5 =5 =5 =1 =1
    phrase 1 * * =1 =1 =2 =1 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 * =1 =3 =1 =3 =3 =3 =3 =1 =1
    phrase 1 * * =2 =1 =2 =1 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 * =4 =1 =4 =4 =4 =4 =1 =1
    phrase 1 * * =1 =2 =2 =1 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 * =3 =3 =1 =3 =3 =3 =3 =1 =1
    phrase 1 * * =2 =2 =2 =1 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 =1 * =6 =6 =6 =6 =1 =1
    phrase 1 * * =1 =1 =1 =2 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 * =1 =1 =3 =3 =3 =3 =3 =1 =1
    phrase 1 * * =2 =1 =1 =2 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 * =1 =4 =4 =4 =4 =4 =1 =1
    phrase 1 * * =1 =2 =1 =2 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 * =3 =1 =3 =3 =3 =3 =3 =1 =1
    phrase 1 * * =2 =2 =1 =2 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 =1 * =5 =5 =5 =5 =5 =1 =1
    phrase 1 * * =1 =1 =2 =2 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 * =1 =3 =3 =3 =3 =3 =3 =1 =1
    phrase 1 * * =2 =1 =2 =2 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 =1 * =4 =4 =4 =4 =4 =4 =1 =1
    phrase 1 * * =1 =2 =2 =2 =2 =2 =2 =2 =1 =1
    phrase 1 * =1 * =3 =3 =3 =3 =3 =3 =3 =1 =1
    phrase 1 * * =2 =2 =2 =2 =2 =2 =2 =2 =1 =1
    phrase 1 * * =1 =1 =1 =1 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 * =1 =1 =1 =1 =1 =1 =1 =3 =1
    phrase 1 * * =2 =1 =1 =1 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 * =1 =1 =1 =1 =1 =1 =4 =1
    phrase 1 * * =1 =2 =1 =1 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 * =3 =1 =1 =1 =1 =1 =1 =3 =1
    phrase 1 * * =2 =2 =1 =1 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 * =1 =1 =1 =1 =1 =5 =1
    phrase 1 * * =1 =1 =2 =1 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 * =1 =3 =1 =1 =1 =1 =1 =3 =1
    phrase 1 * * =2 =1 =2 =1 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 * =4 =1 =1 =1 =1 =1 =4 =1
    phrase 1 * * =1 =2 =2 =1 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 * =3 =3 =1 =1 =1 =1 =1 =3 =1
    phrase 1 * * =2 =2 =2 =1 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 * =1 =1 =1 =1 =6 =1
    phrase 1 * * =1 =1 =1 =2 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 * =1 =1 =3 =1 =1 =1 =1 =3 =1
    phrase 1 * * =2 =1 =1 =2 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 * =1 =4 =1 =1 =1 =1 =4 =1
    phrase 1 * * =1 =2 =1 =2 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 * =3 =1 =3 =1 =1 =1 =1 =3 =1
    phrase 1 * * =2 =2 =1 =2 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 * =5 =1 =1 =1 =1 =5 =1
    phrase 1 * * =1 =1 =2 =2 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 * =1 =3 =3 =1 =1 =1 =1 =3 =1
    phrase 1 * * =2 =1 =2 =2 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 * =4 =4 =1 =1 =1 =1 =4 =1
    phrase 1 * * =1 =2 =2 =2 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 * =3 =3 =3 =1 =1 =1 =1 =3 =1
    phrase 1 * * =2 =2 =2 =2 =1 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 * =1 =1 =1 =7 =1
    phrase 1 * * =1 =1 =1 =1 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 * =1 =1 =1 =3 =1 =1 =1 =3 =1
    phrase 1 * * =2 =1 =1 =1 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 * =1 =1 =4 =1 =1 =1 =4 =1
    phrase 1 * * =1 =2 =1 =1 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 * =3 =1 =1 =3 =1 =1 =1 =3 =1
    phrase 1 * * =2 =2 =1 =1 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 * =1 =5 =1 =1 =1 =5 =1
    phrase 1 * * =1 =1 =2 =1 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 * =1 =3 =1 =3 =1 =1 =1 =3 =1
    phrase 1 * * =2 =1 =2 =1 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 * =4 =1 =4 =1 =1 =1 =4 =1
    phrase 1 * * =1 =2 =2 =1 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 * =3 =3 =1 =3 =1 =1 =1 =3 =1
    phrase 1 * * =2 =2 =2 =1 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 * =6 =1 =1 =1 =6 =1
    phrase 1 * * =1 =1 =1 =2 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 * =1 =1 =3 =3 =1 =1 =1 =3 =1
    phrase 1 * * =2 =1 =1 =2 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 * =1 =4 =4 =1 =1 =1 =4 =1
    phrase 1 * * =1 =2 =1 =2 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 * =3 =1 =3 =3 =1 =1 =1 =3 =1
    phrase 1 * * =2 =2 =1 =2 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 * =5 =5 =1 =1 =1 =5 =1
    phrase 1 * * =1 =1 =2 =2 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 * =1 =3 =3 =3 =1 =1 =1 =3 =1
    phrase 1 * * =2 =1 =2 =2 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 * =4 =4 =4 =1 =1 =1 =4 =1
    phrase 1 * * =1 =2 =2 =2 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 * =3 =3 =3 =3 =1 =1 =1 =3 =1
    phrase 1 * * =2 =2 =2 =2 =2 =1 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 * =1 =1 =8 =1
    phrase 1 * * =1 =1 =1 =1 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 * =1 =1 =1 =1 =3 =1 =1 =3 =1
    phrase 1 * * =2 =1 =1 =1 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 * =1 =1 =1 =4 =1 =1 =4 =1
    phrase 1 * * =1 =2 =1 =1 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 * =3 =1 =1 =1 =3 =1 =1 =3 =1
    phrase 1 * * =2 =2 =1 =1 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 * =1 =1 =5 =1 =1 =5 =1
    phrase 1 * * =1 =1 =2 =1 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 * =1 =3 =1 =1 =3 =1 =1 =3 =1
    phrase 1 * * =2 =1 =2 =1 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 * =4 =1 =1 =4 =1 =1 =4 =1
    phrase 1 * * =1 =2 =2 =1 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 * =3 =3 =1 =1 =3 =1 =1 =3 =1
    phrase 1 * * =2 =2 =2 =1 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 * =1 =6 =1 =1 =6 =1
    phrase 1 * * =1 =1 =1 =2 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 * =1 =1 =3 =1 =3 =1 =1 =3 =1
    phrase 1 * * =2 =1 =1 =2 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 * =1 =4 =1 =4 =1 =1 =4 =1
    phrase 1 * * =1 =2 =1 =2 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 * =3 =1 =3 =1 =3 =1 =1 =3 =1
    phrase 1 * * =2 =2 =1 =2 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 * =5 =1 =5 =1 =1 =5 =1
    phrase 1 * * =1 =1 =2 =2 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 * =1 =3 =3 =1 =3 =1 =1 =3 =1
    phrase 1 * * =2 =1 =2 =2 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 * =4 =4 =1 =4 =1 =1 =4 =1
    phrase 1 * * =1 =2 =2 =2 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 * =3 =3 =3 =1 =3 =1 =1 =3 =1
    phrase 1 * * =2 =2 =2 =2 =1 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 * =7 =1 =1 =7 =1
    phrase 1 * * =1 =1 =1 =1 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 * =1 =1 =1 =3 =3 =1 =1 =3 =1
    phrase 1 * * =2 =1 =1 =1 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 * =1 =1 =4 =4 =1 =1 =4 =1
    phrase 1 * * =1 =2 =1 =1 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 * =3 =1 =1 =3 =3 =1 =1 =3 =1
    phrase 1 * * =2 =2 =1 =1 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 * =1 =5 =5 =1 =1 =5 =1
    phrase 1 * * =1 =1 =2 =1 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 * =1 =3 =1 =3 =3 =1 =1 =3 =1
    phrase 1 * * =2 =1 =2 =1 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 * =4 =1 =4 =4 =1 =1 =4 =1
    phrase 1 * * =1 =2 =2 =1 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 * =3 =3 =1 =3 =3 =1 =1 =3 =1
    phrase 1 * * =2 =2 =2 =1 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 * =6 =6 =1 =1 =6 =1
    phrase 1 * * =1 =1 =1 =2 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 * =1 =1 =3 =3 =3 =1 =1 =3 =1
    phrase 1 * * =2 =1 =1 =2 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 * =1 =4 =4 =4 =1 =1 =4 =1
    phrase 1 * * =1 =2 =1 =2 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 * =3 =1 =3 =3 =3 =1 =1 =3 =1
    phrase 1 * * =2 =2 =1 =2 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 * =5 =5 =5 =1 =1 =5 =1
    phrase 1 * * =1 =1 =2 =2 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 * =1 =3 =3 =3 =3 =1 =1 =3 =1
    phrase 1 * * =2 =1 =2 =2 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 * =4 =4 =4 =4 =1 =1 =4 =1
    phrase 1 * * =1 =2 =2 =2 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 * =3 =3 =3 =3 =3 =1 =1 =3 =1
    phrase 1 * * =2 =2 =2 =2 =2 =2 =1 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 * =1 =9 =1
    phrase 1 * * =1 =1 =1 =1 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 * =1 =1 =1 =1 =1 =3 =1 =3 =1
    phrase 1 * * =2 =1 =1 =1 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 * =1 =1 =1 =1 =4 =1 =4 =1
    phrase 1 * * =1 =2 =1 =1 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 * =3 =1 =1 =1 =1 =3 =1 =3 =1
    phrase 1 * * =2 =2 =1 =1 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 * =1 =1 =1 =5 =1 =5 =1
    phrase 1 * * =1 =1 =2 =1 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 * =1 =3 =1 =1 =1 =3 =1 =3 =1
    phrase 1 * * =2 =1 =2 =1 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 * =4 =1 =1 =1 =4 =1 =4 =1
    phrase 1 * * =1 =2 =2 =1 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 * =3 =3 =1 =1 =1 =3 =1 =3 =1
    phrase 1 * * =2 =2 =2 =1 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 * =1 =1 =6 =1 =6 =1
    phrase 1 * * =1 =1 =1 =2 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 * =1 =1 =3 =1 =1 =3 =1 =3 =1
    phrase 1 * * =2 =1 =1 =2 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 * =1 =4 =1 =1 =4 =1 =4 =1
    phrase 1 * * =1 =2 =1 =2 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 * =3 =1 =3 =1 =1 =3 =1 =3 =1
    phrase 1 * * =2 =2 =1 =2 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 * =5 =1 =1 =5 =1 =5 =1
    phrase 1 * * =1 =1 =2 =2 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 * =1 =3 =3 =1 =1 =3 =1 =3 =1
    phrase 1 * * =2 =1 =2 =2 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 * =4 =4 =1 =1 =4 =1 =4 =1
    phrase 1 * * =1 =2 =2 =2 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 * =3 =3 =3 =1 =1 =3 =1 =3 =1
    phrase 1 * * =2 =2 =2 =2 =1 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 * =1 =7 =1 =7 =1
    phrase 1 * * =1 =1 =1 =1 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 * =1 =1 =1 =3 =1 =3 =1 =3 =1
    phrase 1 * * =2 =1 =1 =1 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 * =1 =1 =4 =1 =4 =1 =4 =1
    phrase 1 * * =1 =2 =1 =1 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 * =3 =1 =1 =3 =1 =3 =1 =3 =1
    phrase 1 * * =2 =2 =1 =1 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 * =1 =5 =1 =5 =1 =5 =1
    phrase 1 * * =1 =1 =2 =1 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 * =1 =3 =1 =3 =1 =3 =1 =3 =1
    phrase 1 * * =2 =1 =2 =1 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 * =4 =1 =4 =1 =4 =1 =4 =1
    phrase 1 * * =1 =2 =2 =1 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 * =3 =3 =1 =3 =1 =3 =1 =3 =1
    phrase 1 * * =2 =2 =2 =1 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 * =6 =1 =6 =1 =6 =1
    phrase 1 * * =1 =1 =1 =2 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 * =1 =1 =3 =3 =1 =3 =1 =3 =1
    phrase 1 * * =2 =1 =1 =2 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 * =1 =4 =4 =1 =4 =1 =4 =1
    phrase 1 * * =1 =2 =1 =2 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 * =3 =1 =3 =3 =1 =3 =1 =3 =1
    phrase 1 * * =2 =2 =1 =2 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 * =5 =5 =1 =5 =1 =5 =1
    phrase 1 * * =1 =1 =2 =2 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 * =1 =3 =3 =3 =1 =3 =1 =3 =1
    phrase 1 * * =2 =1 =2 =2 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 * =4 =4 =4 =1 =4 =1 =4 =1
    phrase 1 * * =1 =2 =2 =2 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 * =3 =3 =3 =3 =1 =3 =1 =3 =1
    phrase 1 * * =2 =2 =2 =2 =2 =1 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 * =8 =1 =8 =1
    phrase 1 * * =1 =1 =1 =1 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 * =1 =1 =1 =1 =3 =3 =1 =3 =1
    phrase 1 * * =2 =1 =1 =1 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 * =1 =1 =1 =4 =4 =1 =4 =1
    phrase 1 * * =1 =2 =1 =1 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 * =3 =1 =1 =1 =3 =3 =1 =3 =1
    phrase 1 * * =2 =2 =1 =1 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 * =1 =1 =5 =5 =1 =5 =1
    phrase 1 * * =1 =1 =2 =1 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 * =1 =3 =1 =1 =3 =3 =1 =3 =1
    phrase 1 * * =2 =1 =2 =1 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 * =4 =1 =1 =4 =4 =1 =4 =1
    phrase 1 * * =1 =2 =2 =1 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 * =3 =3 =1 =1 =3 =3 =1 =3 =1
    phrase 1 * * =2 =2 =2 =1 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 * =1 =6 =6 =1 =6 =1
    phrase 1 * * =1 =1 =1 =2 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 * =1 =1 =3 =1 =3 =3 =1 =3 =1
    phrase 1 * * =2 =1 =1 =2 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 * =1 =4 =1 =4 =4 =1 =4 =1
    phrase 1 * * =1 =2 =1 =2 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 * =3 =1 =3 =1 =3 =3 =1 =3 =1
    phrase 1 * * =2 =2 =1 =2 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 * =5 =1 =5 =5 =1 =5 =1
    phrase 1 * * =1 =1 =2 =2 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 * =1 =3 =3 =1 =3 =3 =1 =3 =1
    phrase 1 * * =2 =1 =2 =2 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 * =4 =4 =1 =4 =4 =1 =4 =1
    phrase 1 * * =1 =2 =2 =2 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 * =3 =3 =3 =1 =3 =3 =1 =3 =1
    phrase 1 * * =2 =2 =2 =2 =1 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 * =7 =7 =1 =7 =1
    phrase 1 * * =1 =1 =1 =1 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 * =1 =1 =1 =3 =3 =3 =1 =3 =1
    phrase 1 * * =2 =1 =1 =1 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 * =1 =1 =4 =4 =4 =1 =4 =1
    phrase 1 * * =1 =2 =1 =1 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 * =3 =1 =1 =3 =3 =3 =1 =3 =1
    phrase 1 * * =2 =2 =1 =1 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 * =1 =5 =5 =5 =1 =5 =1
    phrase 1 * * =1 =1 =2 =1 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 * =1 =3 =1 =3 =3 =3 =1 =3 =1
    phrase 1 * * =2 =1 =2 =1 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 * =4 =1 =4 =4 =4 =1 =4 =1
    phrase 1 * * =1 =2 =2 =1 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 * =3 =3 =1 =3 =3 =3 =1 =3 =1
    phrase 1 * * =2 =2 =2 =1 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 * =6 =6 =6 =1 =6 =1
    phrase 1 * * =1 =1 =1 =2 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 * =1 =1 =3 =3 =3 =3 =1 =3 =1
    phrase 1 * * =2 =1 =1 =2 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 * =1 =4 =4 =4 =4 =1 =4 =1
    phrase 1 * * =1 =2 =1 =2 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 * =3 =1 =3 =3 =3 =3 =1 =3 =1
    phrase 1 * * =2 =2 =1 =2 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 * =5 =5 =5 =5 =1 =5 =1
    phrase 1 * * =1 =1 =2 =2 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 * =1 =3 =3 =3 =3 =3 =1 =3 =1
    phrase 1 * * =2 =1 =2 =2 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 * =4 =4 =4 =4 =4 =1 =4 =1
    phrase 1 * * =1 =2 =2 =2 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 * =3 =3 =3 =3 =3 =3 =1 =3 =1
    phrase 1 * * =2 =2 =2 =2 =2 =2 =2 =1 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 =1 * =10 =1
    phrase 1 * * =1 =1 =1 =1 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 * =1 =1 =1 =1 =1 =1 =3 =3 =1
    phrase 1 * * =2 =1 =1 =1 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 * =1 =1 =1 =1 =1 =4 =4 =1
    phrase 1 * * =1 =2 =1 =1 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 * =3 =1 =1 =1 =1 =1 =3 =3 =1
    phrase 1 * * =2 =2 =1 =1 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 * =1 =1 =1 =1 =5 =5 =1
    phrase 1 * * =1 =1 =2 =1 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 * =1 =3 =1 =1 =1 =1 =3 =3 =1
    phrase 1 * * =2 =1 =2 =1 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 * =4 =1 =1 =1 =1 =4 =4 =1
    phrase 1 * * =1 =2 =2 =1 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 * =3 =3 =1 =1 =1 =1 =3 =3 =1
    phrase 1 * * =2 =2 =2 =1 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 * =1 =1 =1 =6 =6 =1
    phrase 1 * * =1 =1 =1 =2 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 * =1 =1 =3 =1 =1 =1 =3 =3 =1
    phrase 1 * * =2 =1 =1 =2 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 * =1 =4 =1 =1 =1 =4 =4 =1
    phrase 1 * * =1 =2 =1 =2 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 * =3 =1 =3 =1 =1 =1 =3 =3 =1
    phrase 1 * * =2 =2 =1 =2 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 * =5 =1 =1 =1 =5 =5 =1
    phrase 1 * * =1 =1 =2 =2 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 * =1 =3 =3 =1 =1 =1 =3 =3 =1
    phrase 1 * * =2 =1 =2 =2 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 * =4 =4 =1 =1 =1 =4 =4 =1
    phrase 1 * * =1 =2 =2 =2 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 * =3 =3 =3 =1 =1 =1 =3 =3 =1
    phrase 1 * * =2 =2 =2 =2 =1 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 * =1 =1 =7 =7 =1
    phrase 1 * * =1 =1 =1 =1 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 * =1 =1 =1 =3 =1 =1 =3 =3 =1
    phrase 1 * * =2 =1 =1 =1 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 * =1 =1 =4 =1 =1 =4 =4 =1
    phrase 1 * * =1 =2 =1 =1 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 * =3 =1 =1 =3 =1 =1 =3 =3 =1
    phrase 1 * * =2 =2 =1 =1 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 * =1 =5 =1 =1 =5 =5 =1
    phrase 1 * * =1 =1 =2 =1 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 * =1 =3 =1 =3 =1 =1 =3 =3 =1
    phrase 1 * * =2 =1 =2 =1 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 * =4 =1 =4 =1 =1 =4 =4 =1
    phrase 1 * * =1 =2 =2 =1 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 * =3 =3 =1 =3 =1 =1 =3 =3 =1
    phrase 1 * * =2 =2 =2 =1 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 * =6 =1 =1 =6 =6 =1
    phrase 1 * * =1 =1 =1 =2 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 * =1 =1 =3 =3 =1 =1 =3 =3 =1
    phrase 1 * * =2 =1 =1 =2 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 * =1 =4 =4 =1 =1 =4 =4 =1
    phrase 1 * * =1 =2 =1 =2 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 * =3 =1 =3 =3 =1 =1 =3 =3 =1
    phrase 1 * * =2 =2 =1 =2 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 * =5 =5 =1 =1 =5 =5 =1
    phrase 1 * * =1 =1 =2 =2 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 * =1 =3 =3 =3 =1 =1 =3 =3 =1
    phrase 1 * * =2 =1 =2 =2 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 * =4 =4 =4 =1 =1 =4 =4 =1
    phrase 1 * * =1 =2 =2 =2 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 * =3 =3 =3 =3 =1 =1 =3 =3 =1
    phrase 1 * * =2 =2 =2 =2 =2 =1 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 * =1 =8 =8 =1
    phrase 1 * * =1 =1 =1 =1 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 * =1 =1 =1 =1 =3 =1 =3 =3 =1
    phrase 1 * * =2 =1 =1 =1 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 * =1 =1 =1 =4 =1 =4 =4 =1
    phrase 1 * * =1 =2 =1 =1 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 * =3 =1 =1 =1 =3 =1 =3 =3 =1
    phrase 1 * * =2 =2 =1 =1 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 * =1 =1 =5 =1 =5 =5 =1
    phrase 1 * * =1 =1 =2 =1 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 * =1 =3 =1 =1 =3 =1 =3 =3 =1
    phrase 1 * * =2 =1 =2 =1 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 * =4 =1 =1 =4 =1 =4 =4 =1
    phrase 1 * * =1 =2 =2 =1 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 * =3 =3 =1 =1 =3 =1 =3 =3 =1
    phrase 1 * * =2 =2 =2 =1 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 * =1 =6 =1 =6 =6 =1
    phrase 1 * * =1 =1 =1 =2 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 * =1 =1 =3 =1 =3 =1 =3 =3 =1
    phrase 1 * * =2 =1 =1 =2 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 * =1 =4 =1 =4 =1 =4 =4 =1
    phrase 1 * * =1 =2 =1 =2 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 * =3 =1 =3 =1 =3 =1 =3 =3 =1
    phrase 1 * * =2 =2 =1 =2 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 * =5 =1 =5 =1 =5 =5 =1
    phrase 1 * * =1 =1 =2 =2 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 * =1 =3 =3 =1 =3 =1 =3 =3 =1
    phrase 1 * * =2 =1 =2 =2 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 * =4 =4 =1 =4 =1 =4 =4 =1
    phrase 1 * * =1 =2 =2 =2 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 * =3 =3 =3 =1 =3 =1 =3 =3 =1
    phrase 1 * * =2 =2 =2 =2 =1 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 * =7 =1 =7 =7 =1
    phrase 1 * * =1 =1 =1 =1 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 * =1 =1 =1 =3 =3 =1 =3 =3 =1
    phrase 1 * * =2 =1 =1 =1 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 * =1 =1 =4 =4 =1 =4 =4 =1
    phrase 1 * * =1 =2 =1 =1 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 * =3 =1 =1 =3 =3 =1 =3 =3 =1
    phrase 1 * * =2 =2 =1 =1 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 * =1 =5 =5 =1 =5 =5 =1
    phrase 1 * * =1 =1 =2 =1 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 * =1 =3 =1 =3 =3 =1 =3 =3 =1
    phrase 1 * * =2 =1 =2 =1 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 * =4 =1 =4 =4 =1 =4 =4 =1
    phrase 1 * * =1 =2 =2 =1 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 * =3 =3 =1 =3 =3 =1 =3 =3 =1
    phrase 1 * * =2 =2 =2 =1 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 * =6 =6 =1 =6 =6 =1
    phrase 1 * * =1 =1 =1 =2 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 * =1 =1 =3 =3 =3 =1 =3 =3 =1
    phrase 1 * * =2 =1 =1 =2 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 * =1 =4 =4 =4 =1 =4 =4 =1
    phrase 1 * * =1 =2 =1 =2 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 * =3 =1 =3 =3 =3 =1 =3 =3 =1
    phrase 1 * * =2 =2 =1 =2 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 * =5 =5 =5 =1 =5 =5 =1
    phrase 1 * * =1 =1 =2 =2 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 * =1 =3 =3 =3 =3 =1 =3 =3 =1
    phrase 1 * * =2 =1 =2 =2 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 * =4 =4 =4 =4 =1 =4 =4 =1
    phrase 1 * * =1 =2 =2 =2 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 * =3 =3 =3 =3 =3 =1 =3 =3 =1
    phrase 1 * * =2 =2 =2 =2 =2 =2 =1 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 * =9 =9 =1
    phrase 1 * * =1 =1 =1 =1 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 * =1 =1 =1 =1 =1 =3 =3 =3 =1
    phrase 1 * * =2 =1 =1 =1 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 * =1 =1 =1 =1 =4 =4 =4 =1
    phrase 1 * * =1 =2 =1 =1 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 * =3 =1 =1 =1 =1 =3 =3 =3 =1
    phrase 1 * * =2 =2 =1 =1 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 * =1 =1 =1 =5 =5 =5 =1
    phrase 1 * * =1 =1 =2 =1 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 * =1 =3 =1 =1 =1 =3 =3 =3 =1
    phrase 1 * * =2 =1 =2 =1 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 * =4 =1 =1 =1 =4 =4 =4 =1
    phrase 1 * * =1 =2 =2 =1 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 * =3 =3 =1 =1 =1 =3 =3 =3 =1
    phrase 1 * * =2 =2 =2 =1 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 * =1 =1 =6 =6 =6 =1
    phrase 1 * * =1 =1 =1 =2 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 * =1 =1 =3 =1 =1 =3 =3 =3 =1
    phrase 1 * * =2 =1 =1 =2 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 * =1 =4 =1 =1 =4 =4 =4 =1
    phrase 1 * * =1 =2 =1 =2 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 * =3 =1 =3 =1 =1 =3 =3 =3 =1
    phrase 1 * * =2 =2 =1 =2 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 * =5 =1 =1 =5 =5 =5 =1
    phrase 1 * * =1 =1 =2 =2 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 * =1 =3 =3 =1 =1 =3 =3 =3 =1
    phrase 1 * * =2 =1 =2 =2 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 * =4 =4 =1 =1 =4 =4 =4 =1
    phrase 1 * * =1 =2 =2 =2 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 * =3 =3 =3 =1 =1 =3 =3 =3 =1
    phrase 1 * * =2 =2 =2 =2 =1 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 * =1 =7 =7 =7 =1
    phrase 1 * * =1 =1 =1 =1 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 * =1 =1 =1 =3 =1 =3 =3 =3 =1
    phrase 1 * * =2 =1 =1 =1 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 * =1 =1 =4 =1 =4 =4 =4 =1
    phrase 1 * * =1 =2 =1 =1 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 * =3 =1 =1 =3 =1 =3 =3 =3 =1
    phrase 1 * * =2 =2 =1 =1 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 * =1 =5 =1 =5 =5 =5 =1
    phrase 1 * * =1 =1 =2 =1 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 * =1 =3 =1 =3 =1 =3 =3 =3 =1
    phrase 1 * * =2 =1 =2 =1 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 * =4 =1 =4 =1 =4 =4 =4 =1
    phrase 1 * * =1 =2 =2 =1 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 * =3 =3 =1 =3 =1 =3 =3 =3 =1
    phrase 1 * * =2 =2 =2 =1 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 * =6 =1 =6 =6 =6 =1
    phrase 1 * * =1 =1 =1 =2 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 * =1 =1 =3 =3 =1 =3 =3 =3 =1
    phrase 1 * * =2 =1 =1 =2 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 * =1 =4 =4 =1 =4 =4 =4 =1
    phrase 1 * * =1 =2 =1 =2 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 * =3 =1 =3 =3 =1 =3 =3 =3 =1
    phrase 1 * * =2 =2 =1 =2 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 * =5 =5 =1 =5 =5 =5 =1
    phrase 1 * * =1 =1 =2 =2 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 * =1 =3 =3 =3 =1 =3 =3 =3 =1
    phrase 1 * * =2 =1 =2 =2 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 * =4 =4 =4 =1 =4 =4 =4 =1
    phrase 1 * * =1 =2 =2 =2 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 * =3 =3 =3 =3 =1 =3 =3 =3 =1
    phrase 1 * * =2 =2 =2 =2 =2 =1 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 =1 * =8 =8 =8 =1
    phrase 1 * * =1 =1 =1 =1 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 * =1 =1 =1 =1 =3 =3 =3 =3 =1
    phrase 1 * * =2 =1 =1 =1 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 * =1 =1 =1 =4 =4 =4 =4 =1
    phrase 1 * * =1 =2 =1 =1 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 * =3 =1 =1 =1 =3 =3 =3 =3 =1
    phrase 1 * * =2 =2 =1 =1 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 * =1 =1 =5 =5 =5 =5 =1
    phrase 1 * * =1 =1 =2 =1 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 * =1 =3 =1 =1 =3 =3 =3 =3 =1
    phrase 1 * * =2 =1 =2 =1 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 * =4 =1 =1 =4 =4 =4 =4 =1
    phrase 1 * * =1 =2 =2 =1 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 * =3 =3 =1 =1 =3 =3 =3 =3 =1
    phrase 1 * * =2 =2 =2 =1 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 * =1 =6 =6 =6 =6 =1
    phrase 1 * * =1 =1 =1 =2 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 * =1 =1 =3 =1 =3 =3 =3 =3 =1
    phrase 1 * * =2 =1 =1 =2 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 * =1 =4 =1 =4 =4 =4 =4 =1
    phrase 1 * * =1 =2 =1 =2 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 * =3 =1 =3 =1 =3 =3 =3 =3 =1
    phrase 1 * * =2 =2 =1 =2 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 * =5 =1 =5 =5 =5 =5 =1
    phrase 1 * * =1 =1 =2 =2 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 * =1 =3 =3 =1 =3 =3 =3 =3 =1
    phrase 1 * * =2 =1 =2 =2 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 * =4 =4 =1 =4 =4 =4 =4 =1
    phrase 1 * * =1 =2 =2 =2 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 * =3 =3 =3 =1 =3 =3 =3 =3 =1
    phrase 1 * * =2 =2 =2 =2 =1 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 =1 * =7 =7 =7 =7 =1
    phrase 1 * * =1 =1 =1 =1 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 * =1 =1 =1 =3 =3 =3 =3 =3 =1
    phrase 1 * * =2 =1 =1 =1 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 * =1 =1 =4 =4 =4 =4 =4 =1
    phrase 1 * * =1 =2 =1 =1 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 * =3 =1 =1 =3 =3 =3 =3 =3 =1
    phrase 1 * * =2 =2 =1 =1 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 * =1 =5 =5 =5 =5 =5 =1
    phrase 1 * * =1 =1 =2 =1 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 * =1 =3 =1 =3 =3 =3 =3 =3 =1
    phrase 1 * * =2 =1 =2 =1 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 * =4 =1 =4 =4 =4 =4 =4 =1
    phrase 1 * * =1 =2 =2 =1 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 * =3 =3 =1 =3 =3 =3 =3 =3 =1
    phrase 1 * * =2 =2 =2 =1 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 =1 * =6 =6 =6 =6 =6 =1
    phrase 1 * * =1 =1 =1 =2 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 * =1 =1 =3 =3 =3 =3 =3 =3 =1
    phrase 1 * * =2 =1 =1 =2 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 * =1 =4 =4 =4 =4 =4 =4 =1
    phrase 1 * * =1 =2 =1 =2 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 * =3 =1 =3 =3 =3 =3 =3 =3 =1
    phrase 1 * * =2 =2 =1 =2 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 =1 * =5 =5 =5 =5 =5 =5 =1
    phrase 1 * * =1 =1 =2 =2 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 * =1 =3 =3 =3 =3 =3 =3 =3 =1
    phrase 1 * * =2 =1 =2 =2 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 =1 * =4 =4 =4 =4 =4 =4 =4 =1
    phrase 1 * * =1 =2 =2 =2 =2 =2 =2 =2 =2 =1
    phrase 1 * =1 * =3 =3 =3 =3 =3 =3 =3 =3 =1
    phrase 1 * * =2 =2 =2 =2 =2 =2 =2 =2 =2 =1
    phrase 1 * * =1 =1 =1 =1 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 * =1 =1 =1 =1 =1 =1 =1 =1 =3
    phrase 1 * * =2 =1 =1 =1 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 * =1 =1 =1 =1 =1 =1 =1 =4
    phrase 1 * * =1 =2 =1 =1 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 * =3 =1 =1 =1 =1 =1 =1 =1 =3
    phrase 1 * * =2 =2 =1 =1 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 * =1 =1 =1 =1 =1 =1 =5
    phrase 1 * * =1 =1 =2 =1 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 * =1 =3 =1 =1 =1 =1 =1 =1 =3
    phrase 1 * * =2 =1 =2 =1 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 * =4 =1 =1 =1 =1 =1 =1 =4
    phrase 1 * * =1 =2 =2 =1 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 * =3 =3 =1 =1 =1 =1 =1 =1 =3
    phrase 1 * * =2 =2 =2 =1 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 * =1 =1 =1 =1 =1 =6
    phrase 1 * * =1 =1 =1 =2 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 * =1 =1 =3 =1 =1 =1 =1 =1 =3
    phrase 1 * * =2 =1 =1 =2 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 * =1 =4 =1 =1 =1 =1 =1 =4
    phrase 1 * * =1 =2 =1 =2 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 * =3 =1 =3 =1 =1 =1 =1 =1 =3
    phrase 1 * * =2 =2 =1 =2 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 * =5 =1 =1 =1 =1 =1 =5
    phrase 1 * * =1 =1 =2 =2 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 * =1 =3 =3 =1 =1 =1 =1 =1 =3
    phrase 1 * * =2 =1 =2 =2 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 * =4 =4 =1 =1 =1 =1 =1 =4
    phrase 1 * * =1 =2 =2 =2 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 * =3 =3 =3 =1 =1 =1 =1 =1 =3
    phrase 1 * * =2 =2 =2 =2 =1 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 * =1 =1 =1 =1 =7
    phrase 1 * * =1 =1 =1 =1 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 * =1 =1 =1 =3 =1 =1 =1 =1 =3
    phrase 1 * * =2 =1 =1 =1 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 * =1 =1 =4 =1 =1 =1 =1 =4
    phrase 1 * * =1 =2 =1 =1 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 * =3 =1 =1 =3 =1 =1 =1 =1 =3
    phrase 1 * * =2 =2 =1 =1 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 * =1 =5 =1 =1 =1 =1 =5
    phrase 1 * * =1 =1 =2 =1 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 * =1 =3 =1 =3 =1 =1 =1 =1 =3
    phrase 1 * * =2 =1 =2 =1 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 * =4 =1 =4 =1 =1 =1 =1 =4
    phrase 1 * * =1 =2 =2 =1 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 * =3 =3 =1 =3 =1 =1 =1 =1 =3
    phrase 1 * * =2 =2 =2 =1 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 * =6 =1 =1 =1 =1 =6
    phrase 1 * * =1 =1 =1 =2 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 * =1 =1 =3 =3 =1 =1 =1 =1 =3
    phrase 1 * * =2 =1 =1 =2 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 * =1 =4 =4 =1 =1 =1 =1 =4
    phrase 1 * * =1 =2 =1 =2 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 * =3 =1 =3 =3 =1 =1 =1 =1 =3
    phrase 1 * * =2 =2 =1 =2 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 * =5 =5 =1 =1 =1 =1 =5
    phrase 1 * * =1 =1 =2 =2 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 * =1 =3 =3 =3 =1 =1 =1 =1 =3
    phrase 1 * * =2 =1 =2 =2 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 * =4 =4 =4 =1 =1 =1 =1 =4
    phrase 1 * * =1 =2 =2 =2 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 * =3 =3 =3 =3 =1 =1 =1 =1 =3
    phrase 1 * * =2 =2 =2 =2 =2 =1 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 * =1 =1 =1 =8
    phrase 1 * * =1 =1 =1 =1 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 * =1 =1 =1 =1 =3 =1 =1 =1 =3
    phrase 1 * * =2 =1 =1 =1 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 * =1 =1 =1 =4 =1 =1 =1 =4
    phrase 1 * * =1 =2 =1 =1 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 * =3 =1 =1 =1 =3 =1 =1 =1 =3
    phrase 1 * * =2 =2 =1 =1 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 * =1 =1 =5 =1 =1 =1 =5
    phrase 1 * * =1 =1 =2 =1 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 * =1 =3 =1 =1 =3 =1 =1 =1 =3
    phrase 1 * * =2 =1 =2 =1 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 * =4 =1 =1 =4 =1 =1 =1 =4
    phrase 1 * * =1 =2 =2 =1 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 * =3 =3 =1 =1 =3 =1 =1 =1 =3
    phrase 1 * * =2 =2 =2 =1 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 * =1 =6 =1 =1 =1 =6
    phrase 1 * * =1 =1 =1 =2 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 * =1 =1 =3 =1 =3 =1 =1 =1 =3
    phrase 1 * * =2 =1 =1 =2 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 * =1 =4 =1 =4 =1 =1 =1 =4
    phrase 1 * * =1 =2 =1 =2 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 * =3 =1 =3 =1 =3 =1 =1 =1 =3
    phrase 1 * * =2 =2 =1 =2 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 * =5 =1 =5 =1 =1 =1 =5
    phrase 1 * * =1 =1 =2 =2 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 * =1 =3 =3 =1 =3 =1 =1 =1 =3
    phrase 1 * * =2 =1 =2 =2 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 * =4 =4 =1 =4 =1 =1 =1 =4
    phrase 1 * * =1 =2 =2 =2 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 * =3 =3 =3 =1 =3 =1 =1 =1 =3
    phrase 1 * * =2 =2 =2 =2 =1 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 * =7 =1 =1 =1 =7
    phrase 1 * * =1 =1 =1 =1 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 * =1 =1 =1 =3 =3 =1 =1 =1 =3
    phrase 1 * * =2 =1 =1 =1 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 * =1 =1 =4 =4 =1 =1 =1 =4
    phrase 1 * * =1 =2 =1 =1 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 * =3 =1 =1 =3 =3 =1 =1 =1 =3
    phrase 1 * * =2 =2 =1 =1 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 * =1 =5 =5 =1 =1 =1 =5
    phrase 1 * * =1 =1 =2 =1 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 * =1 =3 =1 =3 =3 =1 =1 =1 =3
    phrase 1 * * =2 =1 =2 =1 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 * =4 =1 =4 =4 =1 =1 =1 =4
    phrase 1 * * =1 =2 =2 =1 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 * =3 =3 =1 =3 =3 =1 =1 =1 =3
    phrase 1 * * =2 =2 =2 =1 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 * =6 =6 =1 =1 =1 =6
    phrase 1 * * =1 =1 =1 =2 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 * =1 =1 =3 =3 =3 =1 =1 =1 =3
    phrase 1 * * =2 =1 =1 =2 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 * =1 =4 =4 =4 =1 =1 =1 =4
    phrase 1 * * =1 =2 =1 =2 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 * =3 =1 =3 =3 =3 =1 =1 =1 =3
    phrase 1 * * =2 =2 =1 =2 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 * =5 =5 =5 =1 =1 =1 =5
    phrase 1 * * =1 =1 =2 =2 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 * =1 =3 =3 =3 =3 =1 =1 =1 =3
    phrase 1 * * =2 =1 =2 =2 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 * =4 =4 =4 =4 =1 =1 =1 =4
    phrase 1 * * =1 =2 =2 =2 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 * =3 =3 =3 =3 =3 =1 =1 =1 =3
    phrase 1 * * =2 =2 =2 =2 =2 =2 =1 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 * =1 =1 =9
    phrase 1 * * =1 =1 =1 =1 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 * =1 =1 =1 =1 =1 =3 =1 =1 =3
    phrase 1 * * =2 =1 =1 =1 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 * =1 =1 =1 =1 =4 =1 =1 =4
    phrase 1 * * =1 =2 =1 =1 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 * =3 =1 =1 =1 =1 =3 =1 =1 =3
    phrase 1 * * =2 =2 =1 =1 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 * =1 =1 =1 =5 =1 =1 =5
    phrase 1 * * =1 =1 =2 =1 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 * =1 =3 =1 =1 =1 =3 =1 =1 =3
    phrase 1 * * =2 =1 =2 =1 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 * =4 =1 =1 =1 =4 =1 =1 =4
    phrase 1 * * =1 =2 =2 =1 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 * =3 =3 =1 =1 =1 =3 =1 =1 =3
    phrase 1 * * =2 =2 =2 =1 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 * =1 =1 =6 =1 =1 =6
    phrase 1 * * =1 =1 =1 =2 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 * =1 =1 =3 =1 =1 =3 =1 =1 =3
    phrase 1 * * =2 =1 =1 =2 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 * =1 =4 =1 =1 =4 =1 =1 =4
    phrase 1 * * =1 =2 =1 =2 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 * =3 =1 =3 =1 =1 =3 =1 =1 =3
    phrase 1 * * =2 =2 =1 =2 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 * =5 =1 =1 =5 =1 =1 =5
    phrase 1 * * =1 =1 =2 =2 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 * =1 =3 =3 =1 =1 =3 =1 =1 =3
    phrase 1 * * =2 =1 =2 =2 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 * =4 =4 =1 =1 =4 =1 =1 =4
    phrase 1 * * =1 =2 =2 =2 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 * =3 =3 =3 =1 =1 =3 =1 =1 =3
    phrase 1 * * =2 =2 =2 =2 =1 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 * =1 =7 =1 =1 =7
    phrase 1 * * =1 =1 =1 =1 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 * =1 =1 =1 =3 =1 =3 =1 =1 =3
    phrase 1 * * =2 =1 =1 =1 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 * =1 =1 =4 =1 =4 =1 =1 =4
    phrase 1 * * =1 =2 =1 =1 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 * =3 =1 =1 =3 =1 =3 =1 =1 =3
    phrase 1 * * =2 =2 =1 =1 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 * =1 =5 =1 =5 =1 =1 =5
    phrase 1 * * =1 =1 =2 =1 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 * =1 =3 =1 =3 =1 =3 =1 =1 =3
    phrase 1 * * =2 =1 =2 =1 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 * =4 =1 =4 =1 =4 =1 =1 =4
    phrase 1 * * =1 =2 =2 =1 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 * =3 =3 =1 =3 =1 =3 =1 =1 =3
    phrase 1 * * =2 =2 =2 =1 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 * =6 =1 =6 =1 =1 =6
    phrase 1 * * =1 =1 =1 =2 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 * =1 =1 =3 =3 =1 =3 =1 =1 =3
    phrase 1 * * =2 =1 =1 =2 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 * =1 =4 =4 =1 =4 =1 =1 =4
    phrase 1 * * =1 =2 =1 =2 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 * =3 =1 =3 =3 =1 =3 =1 =1 =3
    phrase 1 * * =2 =2 =1 =2 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 * =5 =5 =1 =5 =1 =1 =5
    phrase 1 * * =1 =1 =2 =2 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 * =1 =3 =3 =3 =1 =3 =1 =1 =3
    phrase 1 * * =2 =1 =2 =2 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 * =4 =4 =4 =1 =4 =1 =1 =4
    phrase 1 * * =1 =2 =2 =2 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 * =3 =3 =3 =3 =1 =3 =1 =1 =3
    phrase 1 * * =2 =2 =2 =2 =2 =1 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 * =8 =1 =1 =8
    phrase 1 * * =1 =1 =1 =1 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 * =1 =1 =1 =1 =3 =3 =1 =1 =3
    phrase 1 * * =2 =1 =1 =1 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 * =1 =1 =1 =4 =4 =1 =1 =4
    phrase 1 * * =1 =2 =1 =1 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 * =3 =1 =1 =1 =3 =3 =1 =1 =3
    phrase 1 * * =2 =2 =1 =1 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 * =1 =1 =5 =5 =1 =1 =5
    phrase 1 * * =1 =1 =2 =1 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 * =1 =3 =1 =1 =3 =3 =1 =1 =3
    phrase 1 * * =2 =1 =2 =1 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 * =4 =1 =1 =4 =4 =1 =1 =4
    phrase 1 * * =1 =2 =2 =1 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 * =3 =3 =1 =1 =3 =3 =1 =1 =3
    phrase 1 * * =2 =2 =2 =1 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 * =1 =6 =6 =1 =1 =6
    phrase 1 * * =1 =1 =1 =2 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 * =1 =1 =3 =1 =3 =3 =1 =1 =3
    phrase 1 * * =2 =1 =1 =2 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 * =1 =4 =1 =4 =4 =1 =1 =4
    phrase 1 * * =1 =2 =1 =2 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 * =3 =1 =3 =1 =3 =3 =1 =1 =3
    phrase 1 * * =2 =2 =1 =2 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 * =5 =1 =5 =5 =1 =1 =5
    phrase 1 * * =1 =1 =2 =2 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 * =1 =3 =3 =1 =3 =3 =1 =1 =3
    phrase 1 * * =2 =1 =2 =2 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 * =4 =4 =1 =4 =4 =1 =1 =4
    phrase 1 * * =1 =2 =2 =2 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 * =3 =3 =3 =1 =3 =3 =1 =1 =3
    phrase 1 * * =2 =2 =2 =2 =1 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 * =7 =7 =1 =1 =7
    phrase 1 * * =1 =1 =1 =1 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 * =1 =1 =1 =3 =3 =3 =1 =1 =3
    phrase 1 * * =2 =1 =1 =1 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 * =1 =1 =4 =4 =4 =1 =1 =4
    phrase 1 * * =1 =2 =1 =1 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 * =3 =1 =1 =3 =3 =3 =1 =1 =3
    phrase 1 * * =2 =2 =1 =1 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 * =1 =5 =5 =5 =1 =1 =5
    phrase 1 * * =1 =1 =2 =1 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 * =1 =3 =1 =3 =3 =3 =1 =1 =3
    phrase 1 * * =2 =1 =2 =1 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 * =4 =1 =4 =4 =4 =1 =1 =4
    phrase 1 * * =1 =2 =2 =1 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 * =3 =3 =1 =3 =3 =3 =1 =1 =3
    phrase 1 * * =2 =2 =2 =1 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 * =6 =6 =6 =1 =1 =6
    phrase 1 * * =1 =1 =1 =2 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 * =1 =1 =3 =3 =3 =3 =1 =1 =3
    phrase 1 * * =2 =1 =1 =2 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 * =1 =4 =4 =4 =4 =1 =1 =4
    phrase 1 * * =1 =2 =1 =2 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 * =3 =1 =3 =3 =3 =3 =1 =1 =3
    phrase 1 * * =2 =2 =1 =2 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 * =5 =5 =5 =5 =1 =1 =5
    phrase 1 * * =1 =1 =2 =2 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 * =1 =3 =3 =3 =3 =3 =1 =1 =3
    phrase 1 * * =2 =1 =2 =2 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 * =4 =4 =4 =4 =4 =1 =1 =4
    phrase 1 * * =1 =2 =2 =2 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 * =3 =3 =3 =3 =3 =3 =1 =1 =3
    phrase 1 * * =2 =2 =2 =2 =2 =2 =2 =1 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 =1 * =1 =10
    phrase 1 * * =1 =1 =1 =1 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 * =1 =1 =1 =1 =1 =1 =3 =1 =3
    phrase 1 * * =2 =1 =1 =1 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 * =1 =1 =1 =1 =1 =4 =1 =4
    phrase 1 * * =1 =2 =1 =1 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 * =3 =1 =1 =1 =1 =1 =3 =1 =3
    phrase 1 * * =2 =2 =1 =1 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 * =1 =1 =1 =1 =5 =1 =5
    phrase 1 * * =1 =1 =2 =1 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 * =1 =3 =1 =1 =1 =1 =3 =1 =3
    phrase 1 * * =2 =1 =2 =1 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 * =4 =1 =1 =1 =1 =4 =1 =4
    phrase 1 * * =1 =2 =2 =1 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 * =3 =3 =1 =1 =1 =1 =3 =1 =3
    phrase 1 * * =2 =2 =2 =1 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 * =1 =1 =1 =6 =1 =6
    phrase 1 * * =1 =1 =1 =2 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 * =1 =1 =3 =1 =1 =1 =3 =1 =3
    phrase 1 * * =2 =1 =1 =2 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 * =1 =4 =1 =1 =1 =4 =1 =4
    phrase 1 * * =1 =2 =1 =2 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 * =3 =1 =3 =1 =1 =1 =3 =1 =3
    phrase 1 * * =2 =2 =1 =2 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 * =5 =1 =1 =1 =5 =1 =5
    phrase 1 * * =1 =1 =2 =2 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 * =1 =3 =3 =1 =1 =1 =3 =1 =3
    phrase 1 * * =2 =1 =2 =2 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 * =4 =4 =1 =1 =1 =4 =1 =4
    phrase 1 * * =1 =2 =2 =2 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 * =3 =3 =3 =1 =1 =1 =3 =1 =3
    phrase 1 * * =2 =2 =2 =2 =1 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 * =1 =1 =7 =1 =7
    phrase 1 * * =1 =1 =1 =1 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 * =1 =1 =1 =3 =1 =1 =3 =1 =3
    phrase 1 * * =2 =1 =1 =1 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 * =1 =1 =4 =1 =1 =4 =1 =4
    phrase 1 * * =1 =2 =1 =1 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 * =3 =1 =1 =3 =1 =1 =3 =1 =3
    phrase 1 * * =2 =2 =1 =1 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 * =1 =5 =1 =1 =5 =1 =5
    phrase 1 * * =1 =1 =2 =1 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 * =1 =3 =1 =3 =1 =1 =3 =1 =3
    phrase 1 * * =2 =1 =2 =1 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 * =4 =1 =4 =1 =1 =4 =1 =4
    phrase 1 * * =1 =2 =2 =1 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 * =3 =3 =1 =3 =1 =1 =3 =1 =3
    phrase 1 * * =2 =2 =2 =1 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 * =6 =1 =1 =6 =1 =6
    phrase 1 * * =1 =1 =1 =2 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 * =1 =1 =3 =3 =1 =1 =3 =1 =3
    phrase 1 * * =2 =1 =1 =2 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 * =1 =4 =4 =1 =1 =4 =1 =4
    phrase 1 * * =1 =2 =1 =2 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 * =3 =1 =3 =3 =1 =1 =3 =1 =3
    phrase 1 * * =2 =2 =1 =2 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 * =5 =5 =1 =1 =5 =1 =5
    phrase 1 * * =1 =1 =2 =2 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 * =1 =3 =3 =3 =1 =1 =3 =1 =3
    phrase 1 * * =2 =1 =2 =2 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 * =4 =4 =4 =1 =1 =4 =1 =4
    phrase 1 * * =1 =2 =2 =2 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 * =3 =3 =3 =3 =1 =1 =3 =1 =3
    phrase 1 * * =2 =2 =2 =2 =2 =1 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 * =1 =8 =1 =8
    phrase 1 * * =1 =1 =1 =1 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 * =1 =1 =1 =1 =3 =1 =3 =1 =3
    phrase 1 * * =2 =1 =1 =1 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 * =1 =1 =1 =4 =1 =4 =1 =4
    phrase 1 * * =1 =2 =1 =1 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 * =3 =1 =1 =1 =3 =1 =3 =1 =3
    phrase 1 * * =2 =2 =1 =1 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 * =1 =1 =5 =1 =5 =1 =5
    phrase 1 * * =1 =1 =2 =1 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 * =1 =3 =1 =1 =3 =1 =3 =1 =3
    phrase 1 * * =2 =1 =2 =1 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 * =4 =1 =1 =4 =1 =4 =1 =4
    phrase 1 * * =1 =2 =2 =1 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 * =3 =3 =1 =1 =3 =1 =3 =1 =3
    phrase 1 * * =2 =2 =2 =1 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 * =1 =6 =1 =6 =1 =6
    phrase 1 * * =1 =1 =1 =2 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 * =1 =1 =3 =1 =3 =1 =3 =1 =3
    phrase 1 * * =2 =1 =1 =2 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 * =1 =4 =1 =4 =1 =4 =1 =4
    phrase 1 * * =1 =2 =1 =2 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 * =3 =1 =3 =1 =3 =1 =3 =1 =3
    phrase 1 * * =2 =2 =1 =2 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 * =5 =1 =5 =1 =5 =1 =5
    phrase 1 * * =1 =1 =2 =2 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 * =1 =3 =3 =1 =3 =1 =3 =1 =3
    phrase 1 * * =2 =1 =2 =2 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 * =4 =4 =1 =4 =1 =4 =1 =4
    phrase 1 * * =1 =2 =2 =2 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 * =3 =3 =3 =1 =3 =1 =3 =1 =3
    phrase 1 * * =2 =2 =2 =2 =1 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 * =7 =1 =7 =1 =7
    phrase 1 * * =1 =1 =1 =1 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 * =1 =1 =1 =3 =3 =1 =3 =1 =3
    phrase 1 * * =2 =1 =1 =1 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 * =1 =1 =4 =4 =1 =4 =1 =4
    phrase 1 * * =1 =2 =1 =1 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 * =3 =1 =1 =3 =3 =1 =3 =1 =3
    phrase 1 * * =2 =2 =1 =1 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 * =1 =5 =5 =1 =5 =1 =5
    phrase 1 * * =1 =1 =2 =1 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 * =1 =3 =1 =3 =3 =1 =3 =1 =3
    phrase 1 * * =2 =1 =2 =1 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 * =4 =1 =4 =4 =1 =4 =1 =4
    phrase 1 * * =1 =2 =2 =1 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 * =3 =3 =1 =3 =3 =1 =3 =1 =3
    phrase 1 * * =2 =2 =2 =1 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 * =6 =6 =1 =6 =1 =6
    phrase 1 * * =1 =1 =1 =2 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 * =1 =1 =3 =3 =3 =1 =3 =1 =3
    phrase 1 * * =2 =1 =1 =2 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 * =1 =4 =4 =4 =1 =4 =1 =4
    phrase 1 * * =1 =2 =1 =2 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 * =3 =1 =3 =3 =3 =1 =3 =1 =3
    phrase 1 * * =2 =2 =1 =2 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 * =5 =5 =5 =1 =5 =1 =5
    phrase 1 * * =1 =1 =2 =2 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 * =1 =3 =3 =3 =3 =1 =3 =1 =3
    phrase 1 * * =2 =1 =2 =2 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 * =4 =4 =4 =4 =1 =4 =1 =4
    phrase 1 * * =1 =2 =2 =2 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 * =3 =3 =3 =3 =3 =1 =3 =1 =3
    phrase 1 * * =2 =2 =2 =2 =2 =2 =1 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 * =9 =1 =9
    phrase 1 * * =1 =1 =1 =1 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 * =1 =1 =1 =1 =1 =3 =3 =1 =3
    phrase 1 * * =2 =1 =1 =1 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 * =1 =1 =1 =1 =4 =4 =1 =4
    phrase 1 * * =1 =2 =1 =1 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 * =3 =1 =1 =1 =1 =3 =3 =1 =3
    phrase 1 * * =2 =2 =1 =1 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 * =1 =1 =1 =5 =5 =1 =5
    phrase 1 * * =1 =1 =2 =1 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 * =1 =3 =1 =1 =1 =3 =3 =1 =3
    phrase 1 * * =2 =1 =2 =1 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 * =4 =1 =1 =1 =4 =4 =1 =4
    phrase 1 * * =1 =2 =2 =1 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 * =3 =3 =1 =1 =1 =3 =3 =1 =3
    phrase 1 * * =2 =2 =2 =1 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 * =1 =1 =6 =6 =1 =6
    phrase 1 * * =1 =1 =1 =2 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 * =1 =1 =3 =1 =1 =3 =3 =1 =3
    phrase 1 * * =2 =1 =1 =2 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 * =1 =4 =1 =1 =4 =4 =1 =4
    phrase 1 * * =1 =2 =1 =2 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 * =3 =1 =3 =1 =1 =3 =3 =1 =3
    phrase 1 * * =2 =2 =1 =2 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 * =5 =1 =1 =5 =5 =1 =5
    phrase 1 * * =1 =1 =2 =2 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 * =1 =3 =3 =1 =1 =3 =3 =1 =3
    phrase 1 * * =2 =1 =2 =2 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 * =4 =4 =1 =1 =4 =4 =1 =4
    phrase 1 * * =1 =2 =2 =2 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 * =3 =3 =3 =1 =1 =3 =3 =1 =3
    phrase 1 * * =2 =2 =2 =2 =1 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 * =1 =7 =7 =1 =7
    phrase 1 * * =1 =1 =1 =1 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 * =1 =1 =1 =3 =1 =3 =3 =1 =3
    phrase 1 * * =2 =1 =1 =1 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 * =1 =1 =4 =1 =4 =4 =1 =4
    phrase 1 * * =1 =2 =1 =1 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 * =3 =1 =1 =3 =1 =3 =3 =1 =3
    phrase 1 * * =2 =2 =1 =1 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 * =1 =5 =1 =5 =5 =1 =5
    phrase 1 * * =1 =1 =2 =1 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 * =1 =3 =1 =3 =1 =3 =3 =1 =3
    phrase 1 * * =2 =1 =2 =1 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 * =4 =1 =4 =1 =4 =4 =1 =4
    phrase 1 * * =1 =2 =2 =1 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 * =3 =3 =1 =3 =1 =3 =3 =1 =3
    phrase 1 * * =2 =2 =2 =1 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 * =6 =1 =6 =6 =1 =6
    phrase 1 * * =1 =1 =1 =2 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 * =1 =1 =3 =3 =1 =3 =3 =1 =3
    phrase 1 * * =2 =1 =1 =2 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 * =1 =4 =4 =1 =4 =4 =1 =4
    phrase 1 * * =1 =2 =1 =2 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 * =3 =1 =3 =3 =1 =3 =3 =1 =3
    phrase 1 * * =2 =2 =1 =2 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 * =5 =5 =1 =5 =5 =1 =5
    phrase 1 * * =1 =1 =2 =2 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 * =1 =3 =3 =3 =1 =3 =3 =1 =3
    phrase 1 * * =2 =1 =2 =2 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 * =4 =4 =4 =1 =4 =4 =1 =4
    phrase 1 * * =1 =2 =2 =2 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 * =3 =3 =3 =3 =1 =3 =3 =1 =3
    phrase 1 * * =2 =2 =2 =2 =2 =1 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 * =8 =8 =1 =8
    phrase 1 * * =1 =1 =1 =1 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 * =1 =1 =1 =1 =3 =3 =3 =1 =3
    phrase 1 * * =2 =1 =1 =1 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 * =1 =1 =1 =4 =4 =4 =1 =4
    phrase 1 * * =1 =2 =1 =1 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 * =3 =1 =1 =1 =3 =3 =3 =1 =3
    phrase 1 * * =2 =2 =1 =1 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 * =1 =1 =5 =5 =5 =1 =5
    phrase 1 * * =1 =1 =2 =1 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 * =1 =3 =1 =1 =3 =3 =3 =1 =3
    phrase 1 * * =2 =1 =2 =1 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 * =4 =1 =1 =4 =4 =4 =1 =4
    phrase 1 * * =1 =2 =2 =1 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 * =3 =3 =1 =1 =3 =3 =3 =1 =3
    phrase 1 * * =2 =2 =2 =1 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 * =1 =6 =6 =6 =1 =6
    phrase 1 * * =1 =1 =1 =2 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 * =1 =1 =3 =1 =3 =3 =3 =1 =3
    phrase 1 * * =2 =1 =1 =2 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 * =1 =4 =1 =4 =4 =4 =1 =4
    phrase 1 * * =1 =2 =1 =2 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 * =3 =1 =3 =1 =3 =3 =3 =1 =3
    phrase 1 * * =2 =2 =1 =2 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 * =5 =1 =5 =5 =5 =1 =5
    phrase 1 * * =1 =1 =2 =2 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 * =1 =3 =3 =1 =3 =3 =3 =1 =3
    phrase 1 * * =2 =1 =2 =2 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 * =4 =4 =1 =4 =4 =4 =1 =4
    phrase 1 * * =1 =2 =2 =2 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 * =3 =3 =3 =1 =3 =3 =3 =1 =3
    phrase 1 * * =2 =2 =2 =2 =1 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 =1 * =7 =7 =7 =1 =7
    phrase 1 * * =1 =1 =1 =1 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 * =1 =1 =1 =3 =3 =3 =3 =1 =3
    phrase 1 * * =2 =1 =1 =1 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 * =1 =1 =4 =4 =4 =4 =1 =4
    phrase 1 * * =1 =2 =1 =1 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 * =3 =1 =1 =3 =3 =3 =3 =1 =3
    phrase 1 * * =2 =2 =1 =1 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 * =1 =5 =5 =5 =5 =1 =5
    phrase 1 * * =1 =1 =2 =1 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 * =1 =3 =1 =3 =3 =3 =3 =1 =3
    phrase 1 * * =2 =1 =2 =1 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 * =4 =1 =4 =4 =4 =4 =1 =4
    phrase 1 * * =1 =2 =2 =1 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 * =3 =3 =1 =3 =3 =3 =3 =1 =3
    phrase 1 * * =2 =2 =2 =1 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 =1 * =6 =6 =6 =6 =1 =6
    phrase 1 * * =1 =1 =1 =2 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 * =1 =1 =3 =3 =3 =3 =3 =1 =3
    phrase 1 * * =2 =1 =1 =2 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 * =1 =4 =4 =4 =4 =4 =1 =4
    phrase 1 * * =1 =2 =1 =2 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 * =3 =1 =3 =3 =3 =3 =3 =1 =3
    phrase 1 * * =2 =2 =1 =2 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 =1 * =5 =5 =5 =5 =5 =1 =5
    phrase 1 * * =1 =1 =2 =2 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 * =1 =3 =3 =3 =3 =3 =3 =1 =3
    phrase 1 * * =2 =1 =2 =2 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 =1 * =4 =4 =4 =4 =4 =4 =1 =4
    phrase 1 * * =1 =2 =2 =2 =2 =2 =2 =2 =1 =2
    phrase 1 * =1 * =3 =3 =3 =3 =3 =3 =3 =1 =3
    phrase 1 * * =2 =2 =2 =2 =2 =2 =2 =2 =1 =2
    phrase 1 * * =1 =1 =1 =1 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 * =1 =1 =1 =1 =1 =1 =1 =3 =3
    phrase 1 * * =2 =1 =1 =1 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 * =1 =1 =1 =1 =1 =1 =4 =4
    phrase 1 * * =1 =2 =1 =1 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 * =3 =1 =1 =1 =1 =1 =1 =3 =3
    phrase 1 * * =2 =2 =1 =1 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 * =1 =1 =1 =1 =1 =5 =5
    phrase 1 * * =1 =1 =2 =1 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 * =1 =3 =1 =1 =1 =1 =1 =3 =3
    phrase 1 * * =2 =1 =2 =1 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 * =4 =1 =1 =1 =1 =1 =4 =4
    phrase 1 * * =1 =2 =2 =1 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 * =3 =3 =1 =1 =1 =1 =1 =3 =3
    phrase 1 * * =2 =2 =2 =1 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 * =1 =1 =1 =1 =6 =6
    phrase 1 * * =1 =1 =1 =2 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 * =1 =1 =3 =1 =1 =1 =1 =3 =3
    phrase 1 * * =2 =1 =1 =2 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 * =1 =4 =1 =1 =1 =1 =4 =4
    phrase 1 * * =1 =2 =1 =2 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 * =3 =1 =3 =1 =1 =1 =1 =3 =3
    phrase 1 * * =2 =2 =1 =2 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 * =5 =1 =1 =1 =1 =5 =5
    phrase 1 * * =1 =1 =2 =2 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 * =1 =3 =3 =1 =1 =1 =1 =3 =3
    phrase 1 * * =2 =1 =2 =2 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 * =4 =4 =1 =1 =1 =1 =4 =4
    phrase 1 * * =1 =2 =2 =2 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 * =3 =3 =3 =1 =1 =1 =1 =3 =3
    phrase 1 * * =2 =2 =2 =2 =1 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 * =1 =1 =1 =7 =7
    phrase 1 * * =1 =1 =1 =1 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 * =1 =1 =1 =3 =1 =1 =1 =3 =3
    phrase 1 * * =2 =1 =1 =1 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 * =1 =1 =4 =1 =1 =1 =4 =4
    phrase 1 * * =1 =2 =1 =1 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 * =3 =1 =1 =3 =1 =1 =1 =3 =3
    phrase 1 * * =2 =2 =1 =1 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 * =1 =5 =1 =1 =1 =5 =5
    phrase 1 * * =1 =1 =2 =1 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 * =1 =3 =1 =3 =1 =1 =1 =3 =3
    phrase 1 * * =2 =1 =2 =1 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 * =4 =1 =4 =1 =1 =1 =4 =4
    phrase 1 * * =1 =2 =2 =1 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 * =3 =3 =1 =3 =1 =1 =1 =3 =3
    phrase 1 * * =2 =2 =2 =1 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 * =6 =1 =1 =1 =6 =6
    phrase 1 * * =1 =1 =1 =2 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 * =1 =1 =3 =3 =1 =1 =1 =3 =3
    phrase 1 * * =2 =1 =1 =2 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 * =1 =4 =4 =1 =1 =1 =4 =4
    phrase 1 * * =1 =2 =1 =2 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 * =3 =1 =3 =3 =1 =1 =1 =3 =3
    phrase 1 * * =2 =2 =1 =2 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 * =5 =5 =1 =1 =1 =5 =5
    phrase 1 * * =1 =1 =2 =2 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 * =1 =3 =3 =3 =1 =1 =1 =3 =3
    phrase 1 * * =2 =1 =2 =2 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 * =4 =4 =4 =1 =1 =1 =4 =4
    phrase 1 * * =1 =2 =2 =2 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 * =3 =3 =3 =3 =1 =1 =1 =3 =3
    phrase 1 * * =2 =2 =2 =2 =2 =1 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 * =1 =1 =8 =8
    phrase 1 * * =1 =1 =1 =1 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 * =1 =1 =1 =1 =3 =1 =1 =3 =3
    phrase 1 * * =2 =1 =1 =1 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 * =1 =1 =1 =4 =1 =1 =4 =4
    phrase 1 * * =1 =2 =1 =1 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 * =3 =1 =1 =1 =3 =1 =1 =3 =3
    phrase 1 * * =2 =2 =1 =1 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 * =1 =1 =5 =1 =1 =5 =5
    phrase 1 * * =1 =1 =2 =1 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 * =1 =3 =1 =1 =3 =1 =1 =3 =3
    phrase 1 * * =2 =1 =2 =1 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 * =4 =1 =1 =4 =1 =1 =4 =4
    phrase 1 * * =1 =2 =2 =1 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 * =3 =3 =1 =1 =3 =1 =1 =3 =3
    phrase 1 * * =2 =2 =2 =1 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 * =1 =6 =1 =1 =6 =6
    phrase 1 * * =1 =1 =1 =2 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 * =1 =1 =3 =1 =3 =1 =1 =3 =3
    phrase 1 * * =2 =1 =1 =2 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 * =1 =4 =1 =4 =1 =1 =4 =4
    phrase 1 * * =1 =2 =1 =2 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 * =3 =1 =3 =1 =3 =1 =1 =3 =3
    phrase 1 * * =2 =2 =1 =2 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 * =5 =1 =5 =1 =1 =5 =5
    phrase 1 * * =1 =1 =2 =2 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 * =1 =3 =3 =1 =3 =1 =1 =3 =3
    phrase 1 * * =2 =1 =2 =2 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 * =4 =4 =1 =4 =1 =1 =4 =4
    phrase 1 * * =1 =2 =2 =2 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 * =3 =3 =3 =1 =3 =1 =1 =3 =3
    phrase 1 * * =2 =2 =2 =2 =1 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 * =7 =1 =1 =7 =7
    phrase 1 * * =1 =1 =1 =1 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 * =1 =1 =1 =3 =3 =1 =1 =3 =3
    phrase 1 * * =2 =1 =1 =1 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 * =1 =1 =4 =4 =1 =1 =4 =4
    phrase 1 * * =1 =2 =1 =1 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 * =3 =1 =1 =3 =3 =1 =1 =3 =3
    phrase 1 * * =2 =2 =1 =1 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 * =1 =5 =5 =1 =1 =5 =5
    phrase 1 * * =1 =1 =2 =1 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 * =1 =3 =1 =3 =3 =1 =1 =3 =3
    phrase 1 * * =2 =1 =2 =1 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 * =4 =1 =4 =4 =1 =1 =4 =4
    phrase 1 * * =1 =2 =2 =1 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 * =3 =3 =1 =3 =3 =1 =1 =3 =3
    phrase 1 * * =2 =2 =2 =1 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 * =6 =6 =1 =1 =6 =6
    phrase 1 * * =1 =1 =1 =2 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 * =1 =1 =3 =3 =3 =1 =1 =3 =3
    phrase 1 * * =2 =1 =1 =2 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 * =1 =4 =4 =4 =1 =1 =4 =4
    phrase 1 * * =1 =2 =1 =2 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 * =3 =1 =3 =3 =3 =1 =1 =3 =3
    phrase 1 * * =2 =2 =1 =2 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 * =5 =5 =5 =1 =1 =5 =5
    phrase 1 * * =1 =1 =2 =2 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 * =1 =3 =3 =3 =3 =1 =1 =3 =3
    phrase 1 * * =2 =1 =2 =2 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 * =4 =4 =4 =4 =1 =1 =4 =4
    phrase 1 * * =1 =2 =2 =2 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 * =3 =3 =3 =3 =3 =1 =1 =3 =3
    phrase 1 * * =2 =2 =2 =2 =2 =2 =1 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 =1 * =1 =9 =9
    phrase 1 * * =1 =1 =1 =1 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 * =1 =1 =1 =1 =1 =3 =1 =3 =3
    phrase 1 * * =2 =1 =1 =1 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 * =1 =1 =1 =1 =4 =1 =4 =4
    phrase 1 * * =1 =2 =1 =1 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 * =3 =1 =1 =1 =1 =3 =1 =3 =3
    phrase 1 * * =2 =2 =1 =1 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 * =1 =1 =1 =5 =1 =5 =5
    phrase 1 * * =1 =1 =2 =1 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 * =1 =3 =1 =1 =1 =3 =1 =3 =3
    phrase 1 * * =2 =1 =2 =1 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 * =4 =1 =1 =1 =4 =1 =4 =4
    phrase 1 * * =1 =2 =2 =1 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 * =3 =3 =1 =1 =1 =3 =1 =3 =3
    phrase 1 * * =2 =2 =2 =1 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 * =1 =1 =6 =1 =6 =6
    phrase 1 * * =1 =1 =1 =2 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 * =1 =1 =3 =1 =1 =3 =1 =3 =3
    phrase 1 * * =2 =1 =1 =2 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 * =1 =4 =1 =1 =4 =1 =4 =4
    phrase 1 * * =1 =2 =1 =2 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 * =3 =1 =3 =1 =1 =3 =1 =3 =3
    phrase 1 * * =2 =2 =1 =2 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 * =5 =1 =1 =5 =1 =5 =5
    phrase 1 * * =1 =1 =2 =2 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 * =1 =3 =3 =1 =1 =3 =1 =3 =3
    phrase 1 * * =2 =1 =2 =2 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 * =4 =4 =1 =1 =4 =1 =4 =4
    phrase 1 * * =1 =2 =2 =2 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 * =3 =3 =3 =1 =1 =3 =1 =3 =3
    phrase 1 * * =2 =2 =2 =2 =1 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 * =1 =7 =1 =7 =7
    phrase 1 * * =1 =1 =1 =1 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 * =1 =1 =1 =3 =1 =3 =1 =3 =3
    phrase 1 * * =2 =1 =1 =1 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 * =1 =1 =4 =1 =4 =1 =4 =4
    phrase 1 * * =1 =2 =1 =1 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 * =3 =1 =1 =3 =1 =3 =1 =3 =3
    phrase 1 * * =2 =2 =1 =1 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 * =1 =5 =1 =5 =1 =5 =5
    phrase 1 * * =1 =1 =2 =1 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 * =1 =3 =1 =3 =1 =3 =1 =3 =3
    phrase 1 * * =2 =1 =2 =1 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 * =4 =1 =4 =1 =4 =1 =4 =4
    phrase 1 * * =1 =2 =2 =1 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 * =3 =3 =1 =3 =1 =3 =1 =3 =3
    phrase 1 * * =2 =2 =2 =1 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 * =6 =1 =6 =1 =6 =6
    phrase 1 * * =1 =1 =1 =2 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 * =1 =1 =3 =3 =1 =3 =1 =3 =3
    phrase 1 * * =2 =1 =1 =2 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 * =1 =4 =4 =1 =4 =1 =4 =4
    phrase 1 * * =1 =2 =1 =2 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 * =3 =1 =3 =3 =1 =3 =1 =3 =3
    phrase 1 * * =2 =2 =1 =2 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 * =5 =5 =1 =5 =1 =5 =5
    phrase 1 * * =1 =1 =2 =2 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 * =1 =3 =3 =3 =1 =3 =1 =3 =3
    phrase 1 * * =2 =1 =2 =2 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 * =4 =4 =4 =1 =4 =1 =4 =4
    phrase 1 * * =1 =2 =2 =2 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 * =3 =3 =3 =3 =1 =3 =1 =3 =3
    phrase 1 * * =2 =2 =2 =2 =2 =1 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 * =8 =1 =8 =8
    phrase 1 * * =1 =1 =1 =1 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 * =1 =1 =1 =1 =3 =3 =1 =3 =3
    phrase 1 * * =2 =1 =1 =1 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 * =1 =1 =1 =4 =4 =1 =4 =4
    phrase 1 * * =1 =2 =1 =1 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 * =3 =1 =1 =1 =3 =3 =1 =3 =3
    phrase 1 * * =2 =2 =1 =1 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 * =1 =1 =5 =5 =1 =5 =5
    phrase 1 * * =1 =1 =2 =1 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 * =1 =3 =1 =1 =3 =3 =1 =3 =3
    phrase 1 * * =2 =1 =2 =1 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 * =4 =1 =1 =4 =4 =1 =4 =4
    phrase 1 * * =1 =2 =2 =1 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 * =3 =3 =1 =1 =3 =3 =1 =3 =3
    phrase 1 * * =2 =2 =2 =1 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 * =1 =6 =6 =1 =6 =6
    phrase 1 * * =1 =1 =1 =2 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 * =1 =1 =3 =1 =3 =3 =1 =3 =3
    phrase 1 * * =2 =1 =1 =2 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 * =1 =4 =1 =4 =4 =1 =4 =4
    phrase 1 * * =1 =2 =1 =2 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 * =3 =1 =3 =1 =3 =3 =1 =3 =3
    phrase 1 * * =2 =2 =1 =2 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 * =5 =1 =5 =5 =1 =5 =5
    phrase 1 * * =1 =1 =2 =2 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 * =1 =3 =3 =1 =3 =3 =1 =3 =3
    phrase 1 * * =2 =1 =2 =2 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 * =4 =4 =1 =4 =4 =1 =4 =4
    phrase 1 * * =1 =2 =2 =2 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 * =3 =3 =3 =1 =3 =3 =1 =3 =3
    phrase 1 * * =2 =2 =2 =2 =1 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 * =7 =7 =1 =7 =7
    phrase 1 * * =1 =1 =1 =1 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 * =1 =1 =1 =3 =3 =3 =1 =3 =3
    phrase 1 * * =2 =1 =1 =1 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 * =1 =1 =4 =4 =4 =1 =4 =4
    phrase 1 * * =1 =2 =1 =1 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 * =3 =1 =1 =3 =3 =3 =1 =3 =3
    phrase 1 * * =2 =2 =1 =1 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 * =1 =5 =5 =5 =1 =5 =5
    phrase 1 * * =1 =1 =2 =1 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 * =1 =3 =1 =3 =3 =3 =1 =3 =3
    phrase 1 * * =2 =1 =2 =1 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 * =4 =1 =4 =4 =4 =1 =4 =4
    phrase 1 * * =1 =2 =2 =1 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 * =3 =3 =1 =3 =3 =3 =1 =3 =3
    phrase 1 * * =2 =2 =2 =1 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 =1 * =6 =6 =6 =1 =6 =6
    phrase 1 * * =1 =1 =1 =2 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 * =1 =1 =3 =3 =3 =3 =1 =3 =3
    phrase 1 * * =2 =1 =1 =2 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 * =1 =4 =4 =4 =4 =1 =4 =4
    phrase 1 * * =1 =2 =1 =2 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 * =3 =1 =3 =3 =3 =3 =1 =3 =3
    phrase 1 * * =2 =2 =1 =2 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 =1 * =5 =5 =5 =5 =1 =5 =5
    phrase 1 * * =1 =1 =2 =2 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 * =1 =3 =3 =3 =3 =3 =1 =3 =3
    phrase 1 * * =2 =1 =2 =2 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 =1 * =4 =4 =4 =4 =4 =1 =4 =4
    phrase 1 * * =1 =2 =2 =2 =2 =2 =2 =1 =2 =2
    phrase 1 * =1 * =3 =3 =3 =3 =3 =3 =1 =3 =3
    phrase 1 * * =2 =2 =2 =2 =2 =2 =2 =1 =2 =2
    phrase 1 * * =1 =1 =1 =1 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 * =1 =1 =1 =1 =1 =1 =3 =3 =3
    phrase 1 * * =2 =1 =1 =1 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 * =1 =1 =1 =1 =1 =4 =4 =4
    phrase 1 * * =1 =2 =1 =1 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 * =3 =1 =1 =1 =1 =1 =3 =3 =3
    phrase 1 * * =2 =2 =1 =1 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 * =1 =1 =1 =1 =5 =5 =5
    phrase 1 * * =1 =1 =2 =1 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 * =1 =3 =1 =1 =1 =1 =3 =3 =3
    phrase 1 * * =2 =1 =2 =1 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 * =4 =1 =1 =1 =1 =4 =4 =4
    phrase 1 * * =1 =2 =2 =1 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 * =3 =3 =1 =1 =1 =1 =3 =3 =3
    phrase 1 * * =2 =2 =2 =1 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 * =1 =1 =1 =6 =6 =6
    phrase 1 * * =1 =1 =1 =2 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 * =1 =1 =3 =1 =1 =1 =3 =3 =3
    phrase 1 * * =2 =1 =1 =2 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 * =1 =4 =1 =1 =1 =4 =4 =4
    phrase 1 * * =1 =2 =1 =2 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 * =3 =1 =3 =1 =1 =1 =3 =3 =3
    phrase 1 * * =2 =2 =1 =2 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 * =5 =1 =1 =1 =5 =5 =5
    phrase 1 * * =1 =1 =2 =2 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 * =1 =3 =3 =1 =1 =1 =3 =3 =3
    phrase 1 * * =2 =1 =2 =2 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 * =4 =4 =1 =1 =1 =4 =4 =4
    phrase 1 * * =1 =2 =2 =2 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 * =3 =3 =3 =1 =1 =1 =3 =3 =3
    phrase 1 * * =2 =2 =2 =2 =1 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 * =1 =1 =7 =7 =7
    phrase 1 * * =1 =1 =1 =1 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 * =1 =1 =1 =3 =1 =1 =3 =3 =3
    phrase 1 * * =2 =1 =1 =1 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 * =1 =1 =4 =1 =1 =4 =4 =4
    phrase 1 * * =1 =2 =1 =1 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 * =3 =1 =1 =3 =1 =1 =3 =3 =3
    phrase 1 * * =2 =2 =1 =1 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 * =1 =5 =1 =1 =5 =5 =5
    phrase 1 * * =1 =1 =2 =1 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 * =1 =3 =1 =3 =1 =1 =3 =3 =3
    phrase 1 * * =2 =1 =2 =1 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 * =4 =1 =4 =1 =1 =4 =4 =4
    phrase 1 * * =1 =2 =2 =1 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 * =3 =3 =1 =3 =1 =1 =3 =3 =3
    phrase 1 * * =2 =2 =2 =1 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 * =6 =1 =1 =6 =6 =6
    phrase 1 * * =1 =1 =1 =2 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 * =1 =1 =3 =3 =1 =1 =3 =3 =3
    phrase 1 * * =2 =1 =1 =2 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 * =1 =4 =4 =1 =1 =4 =4 =4
    phrase 1 * * =1 =2 =1 =2 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 * =3 =1 =3 =3 =1 =1 =3 =3 =3
    phrase 1 * * =2 =2 =1 =2 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 * =5 =5 =1 =1 =5 =5 =5
    phrase 1 * * =1 =1 =2 =2 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 * =1 =3 =3 =3 =1 =1 =3 =3 =3
    phrase 1 * * =2 =1 =2 =2 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 * =4 =4 =4 =1 =1 =4 =4 =4
    phrase 1 * * =1 =2 =2 =2 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 * =3 =3 =3 =3 =1 =1 =3 =3 =3
    phrase 1 * * =2 =2 =2 =2 =2 =1 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 =1 * =1 =8 =8 =8
    phrase 1 * * =1 =1 =1 =1 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 * =1 =1 =1 =1 =3 =1 =3 =3 =3
    phrase 1 * * =2 =1 =1 =1 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 * =1 =1 =1 =4 =1 =4 =4 =4
    phrase 1 * * =1 =2 =1 =1 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 * =3 =1 =1 =1 =3 =1 =3 =3 =3
    phrase 1 * * =2 =2 =1 =1 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 * =1 =1 =5 =1 =5 =5 =5
    phrase 1 * * =1 =1 =2 =1 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 * =1 =3 =1 =1 =3 =1 =3 =3 =3
    phrase 1 * * =2 =1 =2 =1 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 * =4 =1 =1 =4 =1 =4 =4 =4
    phrase 1 * * =1 =2 =2 =1 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 * =3 =3 =1 =1 =3 =1 =3 =3 =3
    phrase 1 * * =2 =2 =2 =1 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 * =1 =6 =1 =6 =6 =6
    phrase 1 * * =1 =1 =1 =2 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 * =1 =1 =3 =1 =3 =1 =3 =3 =3
    phrase 1 * * =2 =1 =1 =2 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 * =1 =4 =1 =4 =1 =4 =4 =4
    phrase 1 * * =1 =2 =1 =2 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 * =3 =1 =3 =1 =3 =1 =3 =3 =3
    phrase 1 * * =2 =2 =1 =2 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 * =5 =1 =5 =1 =5 =5 =5
    phrase 1 * * =1 =1 =2 =2 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 * =1 =3 =3 =1 =3 =1 =3 =3 =3
    phrase 1 * * =2 =1 =2 =2 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 * =4 =4 =1 =4 =1 =4 =4 =4
    phrase 1 * * =1 =2 =2 =2 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 * =3 =3 =3 =1 =3 =1 =3 =3 =3
    phrase 1 * * =2 =2 =2 =2 =1 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 * =7 =1 =7 =7 =7
    phrase 1 * * =1 =1 =1 =1 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 * =1 =1 =1 =3 =3 =1 =3 =3 =3
    phrase 1 * * =2 =1 =1 =1 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 * =1 =1 =4 =4 =1 =4 =4 =4
    phrase 1 * * =1 =2 =1 =1 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 * =3 =1 =1 =3 =3 =1 =3 =3 =3
    phrase 1 * * =2 =2 =1 =1 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 * =1 =5 =5 =1 =5 =5 =5
    phrase 1 * * =1 =1 =2 =1 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 * =1 =3 =1 =3 =3 =1 =3 =3 =3
    phrase 1 * * =2 =1 =2 =1 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 * =4 =1 =4 =4 =1 =4 =4 =4
    phrase 1 * * =1 =2 =2 =1 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 * =3 =3 =1 =3 =3 =1 =3 =3 =3
    phrase 1 * * =2 =2 =2 =1 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 * =6 =6 =1 =6 =6 =6
    phrase 1 * * =1 =1 =1 =2 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 * =1 =1 =3 =3 =3 =1 =3 =3 =3
    phrase 1 * * =2 =1 =1 =2 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 * =1 =4 =4 =4 =1 =4 =4 =4
    phrase 1 * * =1 =2 =1 =2 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 * =3 =1 =3 =3 =3 =1 =3 =3 =3
    phrase 1 * * =2 =2 =1 =2 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 =1 * =5 =5 =5 =1 =5 =5 =5
    phrase 1 * * =1 =1 =2 =2 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 * =1 =3 =3 =3 =3 =1 =3 =3 =3
    phrase 1 * * =2 =1 =2 =2 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 =1 * =4 =4 =4 =4 =1 =4 =4 =4
    phrase 1 * * =1 =2 =2 =2 =2 =2 =1 =2 =2 =2
    phrase 1 * =1 * =3 =3 =3 =3 =3 =1 =3 =3 =3
    phrase 1 * * =2 =2 =2 =2 =2 =2 =1 =2 =2 =2
    phrase 1 * * =1 =1 =1 =1 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 * =1 =1 =1 =1 =1 =3 =3 =3 =3
    phrase 1 * * =2 =1 =1 =1 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 * =1 =1 =1 =1 =4 =4 =4 =4
    phrase 1 * * =1 =2 =1 =1 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 * =3 =1 =1 =1 =1 =3 =3 =3 =3
    phrase 1 * * =2 =2 =1 =1 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 * =1 =1 =1 =5 =5 =5 =5
    phrase 1 * * =1 =1 =2 =1 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 * =1 =3 =1 =1 =1 =3 =3 =3 =3
    phrase 1 * * =2 =1 =2 =1 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 * =4 =1 =1 =1 =4 =4 =4 =4
    phrase 1 * * =1 =2 =2 =1 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 * =3 =3 =1 =1 =1 =3 =3 =3 =3
    phrase 1 * * =2 =2 =2 =1 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 * =1 =1 =6 =6 =6 =6
    phrase 1 * * =1 =1 =1 =2 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 * =1 =1 =3 =1 =1 =3 =3 =3 =3
    phrase 1 * * =2 =1 =1 =2 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 * =1 =4 =1 =1 =4 =4 =4 =4
    phrase 1 * * =1 =2 =1 =2 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 * =3 =1 =3 =1 =1 =3 =3 =3 =3
    phrase 1 * * =2 =2 =1 =2 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 * =5 =1 =1 =5 =5 =5 =5
    phrase 1 * * =1 =1 =2 =2 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 * =1 =3 =3 =1 =1 =3 =3 =3 =3
    phrase 1 * * =2 =1 =2 =2 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 * =4 =4 =1 =1 =4 =4 =4 =4
    phrase 1 * * =1 =2 =2 =2 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 * =3 =3 =3 =1 =1 =3 =3 =3 =3
    phrase 1 * * =2 =2 =2 =2 =1 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 =1 * =1 =7 =7 =7 =7
    phrase 1 * * =1 =1 =1 =1 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 * =1 =1 =1 =3 =1 =3 =3 =3 =3
    phrase 1 * * =2 =1 =1 =1 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 * =1 =1 =4 =1 =4 =4 =4 =4
    phrase 1 * * =1 =2 =1 =1 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 * =3 =1 =1 =3 =1 =3 =3 =3 =3
    phrase 1 * * =2 =2 =1 =1 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 * =1 =5 =1 =5 =5 =5 =5
    phrase 1 * * =1 =1 =2 =1 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 * =1 =3 =1 =3 =1 =3 =3 =3 =3
    phrase 1 * * =2 =1 =2 =1 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 * =4 =1 =4 =1 =4 =4 =4 =4
    phrase 1 * * =1 =2 =2 =1 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 * =3 =3 =1 =3 =1 =3 =3 =3 =3
    phrase 1 * * =2 =2 =2 =1 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 * =6 =1 =6 =6 =6 =6
    phrase 1 * * =1 =1 =1 =2 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 * =1 =1 =3 =3 =1 =3 =3 =3 =3
    phrase 1 * * =2 =1 =1 =2 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 * =1 =4 =4 =1 =4 =4 =4 =4
    phrase 1 * * =1 =2 =1 =2 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 * =3 =1 =3 =3 =1 =3 =3 =3 =3
    phrase 1 * * =2 =2 =1 =2 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 * =5 =5 =1 =5 =5 =5 =5
    phrase 1 * * =1 =1 =2 =2 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 * =1 =3 =3 =3 =1 =3 =3 =3 =3
    phrase 1 * * =2 =1 =2 =2 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 =1 * =4 =4 =4 =1 =4 =4 =4 =4
    phrase 1 * * =1 =2 =2 =2 =2 =1 =2 =2 =2 =2
    phrase 1 * =1 * =3 =3 =3 =3 =1 =3 =3 =3 =3
    phrase 1 * * =2 =2 =2 =2 =2 =1 =2 =2 =2 =2
    phrase 1 * * =1 =1 =1 =1 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 * =1 =1 =1 =1 =3 =3 =3 =3 =3
    phrase 1 * * =2 =1 =1 =1 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 * =1 =1 =1 =4 =4 =4 =4 =4
    phrase 1 * * =1 =2 =1 =1 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 * =3 =1 =1 =1 =3 =3 =3 =3 =3
    phrase 1 * * =2 =2 =1 =1 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 * =1 =1 =5 =5 =5 =5 =5
    phrase 1 * * =1 =1 =2 =1 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 * =1 =3 =1 =1 =3 =3 =3 =3 =3
    phrase 1 * * =2 =1 =2 =1 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 * =4 =1 =1 =4 =4 =4 =4 =4
    phrase 1 * * =1 =2 =2 =1 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 * =3 =3 =1 =1 =3 =3 =3 =3 =3
    phrase 1 * * =2 =2 =2 =1 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 =1 * =1 =6 =6 =6 =6 =6
    phrase 1 * * =1 =1 =1 =2 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 * =1 =1 =3 =1 =3 =3 =3 =3 =3
    phrase 1 * * =2 =1 =1 =2 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 * =1 =4 =1 =4 =4 =4 =4 =4
    phrase 1 * * =1 =2 =1 =2 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 * =3 =1 =3 =1 =3 =3 =3 =3 =3
    phrase 1 * * =2 =2 =1 =2 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 * =5 =1 =5 =5 =5 =5 =5
    phrase 1 * * =1 =1 =2 =2 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 * =1 =3 =3 =1 =3 =3 =3 =3 =3
    phrase 1 * * =2 =1 =2 =2 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 * =4 =4 =1 =4 =4 =4 =4 =4
    phrase 1 * * =1 =2 =2 =2 =1 =2 =2 =2 =2 =2
    phrase 1 * =1 * =3 =3 =3 =1 =3 =3 =3 =3 =3
    phrase 1 * * =2 =2 =2 =2 =1 =2 =2 =2 =2 =2
    phrase 1 * * =1 =1 =1 =1 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 * =1 =1 =1 =3 =3 =3 =3 =3 =3
    phrase 1 * * =2 =1 =1 =1 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 * =1 =1 =4 =4 =4 =4 =4 =4
    phrase 1 * * =1 =2 =1 =1 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 * =3 =1 =1 =3 =3 =3 =3 =3 =3
    phrase 1 * * =2 =2 =1 =1 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 =1 * =1 =5 =5 =5 =5 =5 =5
    phrase 1 * * =1 =1 =2 =1 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 * =1 =3 =1 =3 =3 =3 =3 =3 =3
    phrase 1 * * =2 =1 =2 =1 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 * =4 =1 =4 =4 =4 =4 =4 =4
    phrase 1 * * =1 =2 =2 =1 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 * =3 =3 =1 =3 =3 =3 =3 =3 =3
    phrase 1 * * =2 =2 =2 =1 =2 =2 =2 =2 =2 =2
    phrase 1 * * =1 =1 =1 =2 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 * =1 =1 =3 =3 =3 =3 =3 =3 =3
    phrase 1 * * =2 =1 =1 =2 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 =1 * =1 =4 =4 =4 =4 =4 =4 =4
    phrase 1 * * =1 =2 =1 =2 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 * =3 =1 =3 =3 =3 =3 =3 =3 =3
    phrase 1 * * =2 =2 =1 =2 =2 =2 =2 =2 =2 =2
    phrase 1 * * =1 =1 =2 =2 =2 =2 =2 =2 =2 =2
    phrase 1 * =1 * =1 =3 =3 =3 =3 =3 =3 =3 =3
    phrase 1 * * =2 =1 =2 =2 =2 =2 =2 =2 =2 =2
    phrase 1 * * =1 =2 =2 =2 =2 =2 =2 =2 =2 =2
  end
  rule runs 0.06
    phrase 2 * -1023 -1023 -1023 -1023 -1023 -1023 -1023 -1023 -1023 -1023 -1023
    phrase 2 * -1022 -1022 -1022 -1022 -1022 -1022 -1022 -1022 -1022 -1022 -1022
    phrase 2 * -1021 -1021 -1021 -1021 -1021 -1021 -1021 -1021 -1021 -1021 -1021
    phrase 2 * -1020 -1020 -1020 -1020 -1020 -1020 -1020 -1020 -1020 -1020 -1020
    phrase 2 * -1019 -1019 -1019 -1019 -1019 -1019 -1019 -1019 -1019 -1019 -1019
    phrase 2 * -1018 -1018 -1018 -1018 -1018 -1018 -1018 -1018 -1018 -1018 -1018
    phrase 2 * -1017 -1017 -1017 -1017 -1017 -1017 -1017 -1017 -1017 -1017 -1017
    phrase 2 * -1016 -1016 -1016 -1016 -1016 -1016 -1016 -1016 -1016 -1016 -1016
    phrase 2 * -1015 -1015 -1015 -1015 -1015 -1015 -1015 -1015 -1015 -1015 -1015
    phrase 2 * -1014 -1014 -1014 -1014 -1014 -1014 -1014 -1014 -1014 -1014 -1014
    phrase 2 * -1013 -1013 -1013 -1013 -1013 -1013 -1013 -1013 -1013 -1013 -1013
    phrase 2 * -1012 -1012 -1012 -1012 -1012 -1012 -1012 -1012 -1012 -1012 -1012
    phrase 2 * -1011 -1011 -1011 -1011 -1011 -1011 -1011 -1011 -1011 -1011 -1011
    phrase 2 * -1010 -1010 -1010 -1010 -1010 -1010 -1010 -1010 -1010 -1010 -1010
    phrase 2 * -1009 -1009 -1009 -1009 -1009 -1009 -1009 -1009 -1009 -1009 -1009
    phrase 2 * -1008 -1008 -1008 -1008 -1008 -1008 -1008 -1008 -1008 -1008 -1008
    phrase 2 * -1007 -1007 -1007 -1007 -1007 -1007 -1007 -1007 -1007 -1007 -1007
    phrase 2 * -1006 -1006 -1006 -1006 -1006 -1006 -1006 -1006 -1006 -1006 -1006
    phrase 2 * -1005 -1005 -1005 -1005 -1005 -1005 -1005 -1005 -1005 -1005 -1005
    phrase 2 * -1004 -1004 -1004 -1004 -1004 -1004 -1004 -1004 -1004 -1004 -1004
    phrase 2 * -1003 -1003 -1003 -1003 -1003 -1003 -1003 -1003 -1003 -1003 -1003
    phrase 2 * -1002 -1002 -1002 -1002 -1002 -1002 -1002 -1002 -1002 -1002 -1002
    phrase 2 * -1001 -1001 -1001 -1001 -1001 -1001 -1001 -1001 -1001 -1001 -1001
    phrase 2 * -1000 -1000 -1000 -1000 -1000 -1000 -1000 -1000 -1000 -1000 -1000
    phrase 2 * -999 -999 -999 -999 -999 -999 -999 -999 -999 -999 -999
    phrase 2 * -998 -998 -998 -998 -998 -998 -998 -998 -998 -998 -998
    phrase 2 * -997 -997 -997 -997 -997 -997 -997 -997 -997 -997 -997
    phrase 2 * -996 -996 -996 -996 -996 -996 -996 -996 -996 -996 -996
    phrase 2 * -995 -995 -995 -995 -995 -995 -995 -995 -995 -995 -995
    phrase 2 * -994 -994 -994 -994 -994 -994 -994 -994 -994 -994 -994
    phrase 2 * -993 -993 -993 -993 -993 -993 -993 -993 -993 -993 -993
    phrase 2 * -992 -992 -992 -992 -992 -992 -992 -992 -992 -992 -992
    phrase 2 * -991 -991 -991 -991 -991 -991 -991 -991 -991 -991 -991
    phrase 2 * -990 -990 -990 -990 -990 -990 -990 -990 -990 -990 -990
    phrase 2 * -989 -989 -989 -989 -989 -989 -989 -989 -989 -989 -989
    phrase 2 * -988 -988 -988 -988 -988 -988 -988 -988 -988 -988 -988
    phrase 2 * -987 -987 -987 -987 -987 -987 -987 -987 -987 -987 -987
    phrase 2 * -986 -986 -986 -986 -986 -986 -986 -986 -986 -986 -986
    phrase 2 * -985 -985 -985 -985 -985 -985 -985 -985 -985 -985 -985
    phrase 2 * -984 -984 -984 -984 -984 -984 -984 -984 -984 -984 -984
    phrase 2 * -983 -983 -983 -983 -983 -983 -983 -983 -983 -983 -983
    phrase 2 * -982 -982 -982 -982 -982 -982 -982 -982 -982 -982 -982
    phrase 2 * -981 -981 -981 -981 -981 -981 -981 -981 -981 -981 -981
    phrase 2 * -980 -980 -980 -980 -980 -980 -980 -980 -980 -980 -980
    phrase 2 * -979 -979 -979 -979 -979 -979 -979 -979 -979 -979 -979
    phrase 2 * -978 -978 -978 -978 -978 -978 -978 -978 -978 -978 -978
    phrase 2 * -977 -977 -977 -977 -977 -977 -977 -977 -977 -977 -977
    phrase 2 * -976 -976 -976 -976 -976 -976 -976 -976 -976 -976 -976
    phrase 2 * -975 -975 -975 -975 -975 -975 -975 -975 -975 -975 -975
    phrase 2 * -974 -974 -974 -974 -974 -974 -974 -974 -974 -974 -974
    phrase 2 * -973 -973 -973 -973 -973 -973 -973 -973 -973 -973 -973
    phrase 2 * -972 -972 -972 -972 -972 -972 -972 -972 -972 -972 -972
    phrase 2 * -971 -971 -971 -971 -971 -971 -971 -971 -971 -971 -971
    phrase 2 * -970 -970 -970 -970 -970 -970 -970 -970 -970 -970 -970
    phrase 2 * -969 -969 -969 -969 -969 -969 -969 -969 -969 -969 -969
    phrase 2 * -968 -968 -968 -968 -968 -968 -968 -968 -968 -968 -968
    phrase 2 * -967 -967 -967 -967 -967 -967 -967 -967 -967 -967 -967
    phrase 2 * -966 -966 -966 -966 -966 -966 -966 -966 -966 -966 -966
    phrase 2 * -965 -965 -965 -965 -965 -965 -965 -965 -965 -965 -965
    phrase 2 * -964 -964 -964 -964 -964 -964 -964 -964 -964 -964 -964
    phrase 2 * -963 -963 -963 -963 -963 -963 -963 -963 -963 -963 -963
    phrase 2 * -962 -962 -962 -962 -962 -962 -962 -962 -962 -962 -962
    phrase 2 * -961 -961 -961 -961 -961 -961 -961 -961 -961 -961 -961
    phrase 2 * -960 -960 -960 -960 -960 -960 -960 -960 -960 -960 -960
    phrase 2 * -959 -959 -959 -959 -959 -959 -959 -959 -959 -959 -959
    phrase 2 * -958 -958 -958 -958 -958 -958 -958 -958 -958 -958 -958
    phrase 2 * -957 -957 -957 -957 -957 -957 -957 -957 -957 -957 -957
    phrase 2 * -956 -956 -956 -956 -956 -956 -956 -956 -956 -956 -956
    phrase 2 * -955 -955 -955 -955 -955 -955 -955 -955 -955 -955 -955
    phrase 2 * -954 -954 -954 -954 -954 -954 -954 -954 -954 -954 -954
    phrase 2 * -953 -953 -953 -953 -953 -953 -953 -953 -953 -953 -953
    phrase 2 * -952 -952 -952 -952 -952 -952 -952 -952 -952 -952 -952
    phrase 2 * -951 -951 -951 -951 -951 -951 -951 -951 -951 -951 -951
    phrase 2 * -950 -950 -950 -950 -950 -950 -950 -950 -950 -950 -950
    phrase 2 * -949 -949 -949 -949 -949 -949 -949 -949 -949 -949 -949
    phrase 2 * -948 -948 -948 -948 -948 -948 -948 -948 -948 -948 -948
    phrase 2 * -947 -947 -947 -947 -947 -947 -947 -947 -947 -947 -947
    phrase 2 * -946 -946 -946 -946 -946 -946 -946 -946 -946 -946 -946
    phrase 2 * -945 -945 -945 -945 -945 -945 -945 -945 -945 -945 -945
    phrase 2 * -944 -944 -944 -944 -944 -944 -944 -944 -944 -944 -944
    phrase 2 * -943 -943 -943 -943 -943 -943 -943 -943 -943 -943 -943
    phrase 2 * -942 -942 -942 -942 -942 -942 -942 -942 -942 -942 -942
    phrase 2 * -941 -941 -941 -941 -941 -941 -941 -941 -941 -941 -941
    phrase 2 * -940 -940 -940 -940 -940 -940 -940 -940 -940 -940 -940
    phrase 2 * -939 -939 -939 -939 -939 -939 -939 -939 -939 -939 -939
    phrase 2 * -938 -938 -938 -938 -938 -938 -938 -938 -938 -938 -938
    phrase 2 * -937 -937 -937 -937 -937 -937 -937 -937 -937 -937 -937
    phrase 2 * -936 -936 -936 -936 -936 -936 -936 -936 -936 -936 -936
    phrase 2 * -935 -935 -935 -935 -935 -935 -935 -935 -935 -935 -935
    phrase 2 * -934 -934 -934 -934 -934 -934 -934 -934 -934 -934 -934
    phrase 2 * -933 -933 -933 -933 -933 -933 -933 -933 -933 -933 -933
    phrase 2 * -932 -932 -932 -932 -932 -932 -932 -932 -932 -932 -932
    phrase 2 * -931 -931 -931 -931 -931 -931 -931 -931 -931 -931 -931
    phrase 2 * -930 -930 -930 -930 -930 -930 -930 -930 -930 -930 -930
    phrase 2 * -929 -929 -929 -929 -929 -929 -929 -929 -929 -929 -929
    phrase 2 * -928 -928 -928 -928 -928 -928 -928 -928 -928 -928 -928
    phrase 2 * -927 -927 -927 -927 -927 -927 -927 -927 -927 -927 -927
    phrase 2 * -926 -926 -926 -926 -926 -926 -926 -926 -926 -926 -926
    phrase 2 * -925 -925 -925 -925 -925 -925 -925 -925 -925 -925 -925
    phrase 2 * -924 -924 -924 -924 -924 -924 -924 -924 -924 -924 -924
    phrase 2 * -923 -923 -923 -923 -923 -923 -923 -923 -923 -923 -923
    phrase 2 * -922 -922 -922 -922 -922 -922 -922 -922 -922 -922 -922
    phrase 2 * -921 -921 -921 -921 -921 -921 -921 -921 -921 -921 -921
    phrase 2 * -920 -920 -920 -920 -920 -920 -920 -920 -920 -920 -920
    phrase 2 * -919 -919 -919 -919 -919 -919 -919 -919 -919 -919 -919
    phrase 2 * -918 -918 -918 -918 -918 -918 -918 -918 -918 -918 -918
    phrase 2 * -917 -917 -917 -917 -917 -917 -917 -917 -917 -917 -917
    phrase 2 * -916 -916 -916 -916 -916 -916 -916 -916 -916 -916 -916
    phrase 2 * -915 -915 -915 -915 -915 -915 -915 -915 -915 -915 -915
    phrase 2 * -914 -914 -914 -914 -914 -914 -914 -914 -914 -914 -914
    phrase 2 * -913 -913 -913 -913 -913 -913 -913 -913 -913 -913 -913
    phrase 2 * -912 -912 -912 -912 -912 -912 -912 -912 -912 -912 -912
    phrase 2 * -911 -911 -911 -911 -911 -911 -911 -911 -911 -911 -911
    phrase 2 * -910 -910 -910 -910 -910 -910 -910 -910 -910 -910 -910
    phrase 2 * -909 -909 -909 -909 -909 -909 -909 -909 -909 -909 -909
    phrase 2 * -908 -908 -908 -908 -908 -908 -908 -908 -908 -908 -908
    phrase 2 * -907 -907 -907 -907 -907 -907 -907 -907 -907 -907 -907
    phrase 2 * -906 -906 -906 -906 -906 -906 -906 -906 -906 -906 -906
    phrase 2 * -905 -905 -905 -905 -905 -905 -905 -905 -905 -905 -905
    phrase 2 * -904 -904 -904 -904 -904 -904 -904 -904 -904 -904 -904
    phrase 2 * -903 -903 -903 -903 -903 -903 -903 -903 -903 -903 -903
    phrase 2 * -902 -902 -902 -902 -902 -902 -902 -902 -902 -902 -902
    phrase 2 * -901 -901 -901 -901 -901 -901 -901 -901 -901 -901 -901
    phrase 2 * -900 -900 -900 -900 -900 -900 -900 -900 -900 -900 -900
    phrase 2 * -899 -899 -899 -899 -899 -899 -899 -899 -899 -899 -899
    phrase 2 * -898 -898 -898 -898 -898 -898 -898 -898 -898 -898 -898
    phrase 2 * -897 -897 -897 -897 -897 -897 -897 -897 -897 -897 -897
    phrase 2 * -896 -896 -896 -896 -896 -896 -896 -896 -896 -896 -896
    phrase 2 * -895 -895 -895 -895 -895 -895 -895 -895 -895 -895 -895
    phrase 2 * -894 -894 -894 -894 -894 -894 -894 -894 -894 -894 -894
    phrase 2 * -893 -893 -893 -893 -893 -893 -893 -893 -893 -893 -893
    phrase 2 * -892 -892 -892 -892 -892 -892 -892 -892 -892 -892 -892
    phrase 2 * -891 -891 -891 -891 -891 -891 -891 -891 -891 -891 -891
    phrase 2 * -890 -890 -890 -890 -890 -890 -890 -890 -890 -890 -890
    phrase 2 * -889 -889 -889 -889 -889 -889 -889 -889 -889 -889 -889
    phrase 2 * -888 -888 -888 -888 -888 -888 -888 -888 -888 -888 -888
    phrase 2 * -887 -887 -887 -887 -887 -887 -887 -887 -887 -887 -887
    phrase 2 * -886 -886 -886 -886 -886 -886 -886 -886 -886 -886 -886
    phrase 2 * -885 -885 -885 -885 -885 -885 -885 -885 -885 -885 -885
    phrase 2 * -884 -884 -884 -884 -884 -884 -884 -884 -884 -884 -884
    phrase 2 * -883 -883 -883 -883 -883 -883 -883 -883 -883 -883 -883
    phrase 2 * -882 -882 -882 -882 -882 -882 -882 -882 -882 -882 -882
    phrase 2 * -881 -881 -881 -881 -881 -881 -881 -881 -881 -881 -881
    phrase 2 * -880 -880 -880 -880 -880 -880 -880 -880 -880 -880 -880
    phrase 2 * -879 -879 -879 -879 -879 -879 -879 -879 -879 -879 -879
    phrase 2 * -878 -878 -878 -878 -878 -878 -878 -878 -878 -878 -878
    phrase 2 * -877 -877 -877 -877 -877 -877 -877 -877 -877 -877 -877
    phrase 2 * -876 -876 -876 -876 -876 -876 -876 -876 -876 -876 -876
    phrase 2 * -875 -875 -875 -875 -875 -875 -875 -875 -875 -875 -875
    phrase 2 * -874 -874 -874 -874 -874 -874 -874 -874 -874 -874 -874
    phrase 2 * -873 -873 -873 -873 -873 -873 -873 -873 -873 -873 -873
    phrase 2 * -872 -872 -872 -872 -872 -872 -872 -872 -872 -872 -872
    phrase 2 * -871 -871 -871 -871 -871 -871 -871 -871 -871 -871 -871
    phrase 2 * -870 -870 -870 -870 -870 -870 -870 -870 -870 -870 -870
    phrase 2 * -869 -869 -869 -869 -869 -869 -869 -869 -869 -869 -869
    phrase 2 * -868 -868 -868 -868 -868 -868 -868 -868 -868 -868 -868
    phrase 2 * -867 -867 -867 -867 -867 -867 -867 -867 -867 -867 -867
    phrase 2 * -866 -866 -866 -866 -866 -866 -866 -866 -866 -866 -866
    phrase 2 * -865 -865 -865 -865 -865 -865 -865 -865 -865 -865 -865
    phrase 2 * -864 -864 -864 -864 -864 -864 -864 -864 -864 -864 -864
    phrase 2 * -863 -863 -863 -863 -863 -863 -863 -863 -863 -863 -863
    phrase 2 * -862 -862 -862 -862 -862 -862 -862 -862 -862 -862 -862
    phrase 2 * -861 -861 -861 -861 -861 -861 -861 -861 -861 -861 -861
    phrase 2 * -860 -860 -860 -860 -860 -860 -860 -860 -860 -860 -860
    phrase 2 * -859 -859 -859 -859 -859 -859 -859 -859 -859 -859 -859
    phrase 2 * -858 -858 -858 -858 -858 -858 -858 -858 -858 -858 -858
    phrase 2 * -857 -857 -857 -857 -857 -857 -857 -857 -857 -857 -857
    phrase 2 * -856 -856 -856 -856 -856 -856 -856 -856 -856 -856 -856
    phrase 2 * -855 -855 -855 -855 -855 -855 -855 -855 -855 -855 -855
    phrase 2 * -854 -854 -854 -854 -854 -854 -854 -854 -854 -854 -854
    phrase 2 * -853 -853 -853 -853 -853 -853 -853 -853 -853 -853 -853
    phrase 2 * -852 -852 -852 -852 -852 -852 -852 -852 -852 -852 -852
    phrase 2 * -851 -851 -851 -851 -851 -851 -851 -851 -851 -851 -851
    phrase 2 * -850 -850 -850 -850 -850 -850 -850 -850 -850 -850 -850
    phrase 2 * -849 -849 -849 -849 -849 -849 -849 -849 -849 -849 -849
    phrase 2 * -848 -848 -848 -848 -848 -848 -848 -848 -848 -848 -848
    phrase 2 * -847 -847 -847 -847 -847 -847 -847 -847 -847 -847 -847
    phrase 2 * -846 -846 -846 -846 -846 -846 -846 -846 -846 -846 -846
    phrase 2 * -845 -845 -845 -845 -845 -845 -845 -845 -845 -845 -845
    phrase 2 * -844 -844 -844 -844 -844 -844 -844 -844 -844 -844 -844
    phrase 2 * -843 -843 -843 -843 -843 -843 -843 -843 -843 -843 -843
    phrase 2 * -842 -842 -842 -842 -842 -842 -842 -842 -842 -842 -842
    phrase 2 * -841 -841 -841 -841 -841 -841 -841 -841 -841 -841 -841
    phrase 2 * -840 -840 -840 -840 -840 -840 -840 -840 -840 -840 -840
    phrase 2 * -839 -839 -839 -839 -839 -839 -839 -839 -839 -839 -839
    phrase 2 * -838 -838 -838 -838 -838 -838 -838 -838 -838 -838 -838
    phrase 2 * -837 -837 -837 -837 -837 -837 -837 -837 -837 -837 -837
    phrase 2 * -836 -836 -836 -836 -836 -836 -836 -836 -836 -836 -836
    phrase 2 * -835 -835 -835 -835 -835 -835 -835 -835 -835 -835 -835
    phrase 2 * -834 -834 -834 -834 -834 -834 -834 -834 -834 -834 -834
    phrase 2 * -833 -833 -833 -833 -833 -833 -833 -833 -833 -833 -833
    phrase 2 * -832 -832 -832 -832 -832 -832 -832 -832 -832 -832 -832
    phrase 2 * -831 -831 -831 -831 -831 -831 -831 -831 -831 -831 -831
    phrase 2 * -830 -830 -830 -830 -830 -830 -830 -830 -830 -830 -830
    phrase 2 * -829 -829 -829 -829 -829 -829 -829 -829 -829 -829 -829
    phrase 2 * -828 -828 -828 -828 -828 -828 -828 -828 -828 -828 -828
    phrase 2 * -827 -827 -827 -827 -827 -827 -827 -827 -827 -827 -827
    phrase 2 * -826 -826 -826 -826 -826 -826 -826 -826 -826 -826 -826
    phrase 2 * -825 -825 -825 -825 -825 -825 -825 -825 -825 -825 -825
    phrase 2 * -824 -824 -824 -824 -824 -824 -824 -824 -824 -824 -824
    phrase 2 * -823 -823 -823 -823 -823 -823 -823 -823 -823 -823 -823
    phrase 2 * -822 -822 -822 -822 -822 -822 -822 -822 -822 -822 -822
    phrase 2 * -821 -821 -821 -821 -821 -821 -821 -821 -821 -821 -821
    phrase 2 * -820 -820 -820 -820 -820 -820 -820 -820 -820 -820 -820
    phrase 2 * -819 -819 -819 -819 -819 -819 -819 -819 -819 -819 -819
    phrase 2 * -818 -818 -818 -818 -818 -818 -818 -818 -818 -818 -818
    phrase 2 * -817 -817 -817 -817 -817 -817 -817 -817 -817 -817 -817
    phrase 2 * -816 -816 -816 -816 -816 -816 -816 -816 -816 -816 -816
    phrase 2 * -815 -815 -815 -815 -815 -815 -815 -815 -815 -815 -815
    phrase 2 * -814 -814 -814 -814 -814 -814 -814 -814 -814 -814 -814
    phrase 2 * -813 -813 -813 -813 -813 -813 -813 -813 -813 -813 -813
    phrase 2 * -812 -812 -812 -812 -812 -812 -812 -812 -812 -812 -812
    phrase 2 * -811 -811 -811 -811 -811 -811 -811 -811 -811 -811 -811
    phrase 2 * -810 -810 -810 -810 -810 -810 -810 -810 -810 -810 -810
    phrase 2 * -809 -809 -809 -809 -809 -809 -809 -809 -809 -809 -809
    phrase 2 * -808 -808 -808 -808 -808 -808 -808 -808 -808 -808 -808
    phrase 2 * -807 -807 -807 -807 -807 -807 -807 -807 -807 -807 -807
    phrase 2 * -806 -806 -806 -806 -806 -806 -806 -806 -806 -806 -806
    phrase 2 * -805 -805 -805 -805 -805 -805 -805 -805 -805 -805 -805
    phrase 2 * -804 -804 -804 -804 -804 -804 -804 -804 -804 -804 -804
    phrase 2 * -803 -803 -803 -803 -803 -803 -803 -803 -803 -803 -803
    phrase 2 * -802 -802 -802 -802 -802 -802 -802 -802 -802 -802 -802
    phrase 2 * -801 -801 -801 -801 -801 -801 -801 -801 -801 -801 -801
    phrase 2 * -800 -800 -800 -800 -800 -800 -800 -800 -800 -800 -800
    phrase 2 * -799 -799 -799 -799 -799 -799 -799 -799 -799 -799 -799
    phrase 2 * -798 -798 -798 -798 -798 -798 -798 -798 -798 -798 -798
    phrase 2 * -797 -797 -797 -797 -797 -797 -797 -797 -797 -797 -797
    phrase 2 * -796 -796 -796 -796 -796 -796 -796 -796 -796 -796 -796
    phrase 2 * -795 -795 -795 -795 -795 -795 -795 -795 -795 -795 -795
    phrase 2 * -794 -794 -794 -794 -794 -794 -794 -794 -794 -794 -794
    phrase 2 * -793 -793 -793 -793 -793 -793 -793 -793 -793 -793 -793
    phrase 2 * -792 -792 -792 -792 -792 -792 -792 -792 -792 -792 -792
    phrase 2 * -791 -791 -791 -791 -791 -791 -791 -791 -791 -791 -791
    phrase 2 * -790 -790 -790 -790 -790 -790 -790 -790 -790 -790 -790
    phrase 2 * -789 -789 -789 -789 -789 -789 -789 -789 -789 -789 -789
    phrase 2 * -788 -788 -788 -788 -788 -788 -788 -788 -788 -788 -788
    phrase 2 * -787 -787 -787 -787 -787 -787 -787 -787 -787 -787 -787
    phrase 2 * -786 -786 -786 -786 -786 -786 -786 -786 -786 -786 -786
    phrase 2 * -785 -785 -785 -785 -785 -785 -785 -785 -785 -785 -785
    phrase 2 * -784 -784 -784 -784 -784 -784 -784 -784 -784 -784 -784
    phrase 2 * -783 -783 -783 -783 -783 -783 -783 -783 -783 -783 -783
    phrase 2 * -782 -782 -782 -782 -782 -782 -782 -782 -782 -782 -782
    phrase 2 * -781 -781 -781 -781 -781 -781 -781 -781 -781 -781 -781
    phrase 2 * -780 -780 -780 -780 -780 -780 -780 -780 -780 -780 -780
    phrase 2 * -779 -779 -779 -779 -779 -779 -779 -779 -779 -779 -779
    phrase 2 * -778 -778 -778 -778 -778 -778 -778 -778 -778 -778 -778
    phrase 2 * -777 -777 -777 -777 -777 -777 -777 -777 -777 -777 -777
    phrase 2 * -776 -776 -776 -776 -776 -776 -776 -776 -776 -776 -776
    phrase 2 * -775 -775 -775 -775 -775 -775 -775 -775 -775 -775 -775
    phrase 2 * -774 -774 -774 -774 -774 -774 -774 -774 -774 -774 -774
    phrase 2 * -773 -773 -773 -773 -773 -773 -773 -773 -773 -773 -773
    phrase 2 * -772 -772 -772 -772 -772 -772 -772 -772 -772 -772 -772
    phrase 2 * -771 -771 -771 -771 -771 -771 -771 -771 -771 -771 -771
    phrase 2 * -770 -770 -770 -770 -770 -770 -770 -770 -770 -770 -770
    phrase 2 * -769 -769 -769 -769 -769 -769 -769 -769 -769 -769 -769
    phrase 2 * -768 -768 -768 -768 -768 -768 -768 -768 -768 -768 -768
    phrase 2 * -767 -767 -767 -767 -767 -767 -767 -767 -767 -767 -767
    phrase 2 * -766 -766 -766 -766 -766 -766 -766 -766 -766 -766 -766
    phrase 2 * -765 -765 -765 -765 -765 -765 -765 -765 -765 -765 -765
    phrase 2 * -764 -764 -764 -764 -764 -764 -764 -764 -764 -764 -764
    phrase 2 * -763 -763 -763 -763 -763 -763 -763 -763 -763 -763 -763
    phrase 2 * -762 -762 -762 -762 -762 -762 -762 -762 -762 -762 -762
    phrase 2 * -761 -761 -761 -761 -761 -761 -761 -761 -761 -761 -761
    phrase 2 * -760 -760 -760 -760 -760 -760 -760 -760 -760 -760 -760
    phrase 2 * -759 -759 -759 -759 -759 -759 -759 -759 -759 -759 -759
    phrase 2 * -758 -758 -758 -758 -758 -758 -758 -758 -758 -758 -758
    phrase 2 * -757 -757 -757 -757 -757 -757 -757 -757 -757 -757 -757
    phrase 2 * -756 -756 -756 -756 -756 -756 -756 -756 -756 -756 -756
    phrase 2 * -755 -755 -755 -755 -755 -755 -755 -755 -755 -755 -755
    phrase 2 * -754 -754 -754 -754 -754 -754 -754 -754 -754 -754 -754
    phrase 2 * -753 -753 -753 -753 -753 -753 -753 -753 -753 -753 -753
    phrase 2 * -752 -752 -752 -752 -752 -752 -752 -752 -752 -752 -752
    phrase 2 * -751 -751 -751 -751 -751 -751 -751 -751 -751 -751 -751
    phrase 2 * -750 -750 -750 -750 -750 -750 -750 -750 -750 -750 -750
    phrase 2 * -749 -749 -749 -749 -749 -749 -749 -749 -749 -749 -749
    phrase 2 * -748 -748 -748 -748 -748 -748 -748 -748 -748 -748 -748
    phrase 2 * -747 -747 -747 -747 -747 -747 -747 -747 -747 -747 -747
    phrase 2 * -746 -746 -746 -746 -746 -746 -746 -746 -746 -746 -746
    phrase 2 * -745 -745 -745 -745 -745 -745 -745 -745 -745 -745 -745
    phrase 2 * -744 -744 -744 -744 -744 -744 -744 -744 -744 -744 -744
    phrase 2 * -743 -743 -743 -743 -743 -743 -743 -743 -743 -743 -743
    phrase 2 * -742 -742 -742 -742 -742 -742 -742 -742 -742 -742 -742
    phrase 2 * -741 -741 -741 -741 -741 -741 -741 -741 -741 -741 -741
    phrase 2 * -740 -740 -740 -740 -740 -740 -740 -740 -740 -740 -740
    phrase 2 * -739 -739 -739 -739 -739 -739 -739 -739 -739 -739 -739
    phrase 2 * -738 -738 -738 -738 -738 -738 -738 -738 -738 -738 -738
    phrase 2 * -737 -737 -737 -737 -737 -737 -737 -737 -737 -737 -737
    phrase 2 * -736 -736 -736 -736 -736 -736 -736 -736 -736 -736 -736
    phrase 2 * -735 -735 -735 -735 -735 -735 -735 -735 -735 -735 -735
    phrase 2 * -734 -734 -734 -734 -734 -734 -734 -734 -734 -734 -734
    phrase 2 * -733 -733 -733 -733 -733 -733 -733 -733 -733 -733 -733
    phrase 2 * -732 -732 -732 -732 -732 -732 -732 -732 -732 -732 -732
    phrase 2 * -731 -731 -731 -731 -731 -731 -731 -731 -731 -731 -731
    phrase 2 * -730 -730 -730 -730 -730 -730 -730 -730 -730 -730 -730
    phrase 2 * -729 -729 -729 -729 -729 -729 -729 -729 -729 -729 -729
    phrase 2 * -728 -728 -728 -728 -728 -728 -728 -728 -728 -728 -728
    phrase 2 * -727 -727 -727 -727 -727 -727 -727 -727 -727 -727 -727
    phrase 2 * -726 -726 -726 -726 -726 -726 -726 -726 -726 -726 -726
    phrase 2 * -725 -725 -725 -725 -725 -725 -725 -725 -725 -725 -725
    phrase 2 * -724 -724 -724 -724 -724 -724 -724 -724 -724 -724 -724
    phrase 2 * -723 -723 -723 -723 -723 -723 -723 -723 -723 -723 -723
    phrase 2 * -722 -722 -722 -722 -722 -722 -722 -722 -722 -722 -722
    phrase 2 * -721 -721 -721 -721 -721 -721 -721 -721 -721 -721 -721
    phrase 2 * -720 -720 -720 -720 -720 -720 -720 -720 -720 -720 -720
    phrase 2 * -719 -719 -719 -719 -719 -719 -719 -719 -719 -719 -719
    phrase 2 * -718 -718 -718 -718 -718 -718 -718 -718 -718 -718 -718
    phrase 2 * -717 -717 -717 -717 -717 -717 -717 -717 -717 -717 -717
    phrase 2 * -716 -716 -716 -716 -716 -716 -716 -716 -716 -716 -716
    phrase 2 * -715 -715 -715 -715 -715 -715 -715 -715 -715 -715 -715
    phrase 2 * -714 -714 -714 -714 -714 -714 -714 -714 -714 -714 -714
    phrase 2 * -713 -713 -713 -713 -713 -713 -713 -713 -713 -713 -713
    phrase 2 * -712 -712 -712 -712 -712 -712 -712 -712 -712 -712 -712
    phrase 2 * -711 -711 -711 -711 -711 -711 -711 -711 -711 -711 -711
    phrase 2 * -710 -710 -710 -710 -710 -710 -710 -710 -710 -710 -710
    phrase 2 * -709 -709 -709 -709 -709 -709 -709 -709 -709 -709 -709
    phrase 2 * -708 -708 -708 -708 -708 -708 -708 -708 -708 -708 -708
    phrase 2 * -707 -707 -707 -707 -707 -707 -707 -707 -707 -707 -707
    phrase 2 * -706 -706 -706 -706 -706 -706 -706 -706 -706 -706 -706
    phrase 2 * -705 -705 -705 -705 -705 -705 -705 -705 -705 -705 -705
    phrase 2 * -704 -704 -704 -704 -704 -704 -704 -704 -704 -704 -704
    phrase 2 * -703 -703 -703 -703 -703 -703 -703 -703 -703 -703 -703
    phrase 2 * -702 -702 -702 -702 -702 -702 -702 -702 -702 -702 -702
    phrase 2 * -701 -701 -701 -701 -701 -701 -701 -701 -701 -701 -701
    phrase 2 * -700 -700 -700 -700 -700 -700 -700 -700 -700 -700 -700
    phrase 2 * -699 -699 -699 -699 -699 -699 -699 -699 -699 -699 -699
    phrase 2 * -698 -698 -698 -698 -698 -698 -698 -698 -698 -698 -698
    phrase 2 * -697 -697 -697 -697 -697 -697 -697 -697 -697 -697 -697
    phrase 2 * -696 -696 -696 -696 -696 -696 -696 -696 -696 -696 -696
    phrase 2 * -695 -695 -695 -695 -695 -695 -695 -695 -695 -695 -695
    phrase 2 * -694 -694 -694 -694 -694 -694 -694 -694 -694 -694 -694
    phrase 2 * -693 -693 -693 -693 -693 -693 -693 -693 -693 -693 -693
    phrase 2 * -692 -692 -692 -692 -692 -692 -692 -692 -692 -692 -692
    phrase 2 * -691 -691 -691 -691 -691 -691 -691 -691 -691 -691 -691
    phrase 2 * -690 -690 -690 -690 -690 -690 -690 -690 -690 -690 -690
    phrase 2 * -689 -689 -689 -689 -689 -689 -689 -689 -689 -689 -689
    phrase 2 * -688 -688 -688 -688 -688 -688 -688 -688 -688 -688 -688
    phrase 2 * -687 -687 -687 -687 -687 -687 -687 -687 -687 -687 -687
    phrase 2 * -686 -686 -686 -686 -686 -686 -686 -686 -686 -686 -686
    phrase 2 * -685 -685 -685 -685 -685 -685 -685 -685 -685 -685 -685
    phrase 2 * -684 -684 -684 -684 -684 -684 -684 -684 -684 -684 -684
    phrase 2 * -683 -683 -683 -683 -683 -683 -683 -683 -683 -683 -683
    phrase 2 * -682 -682 -682 -682 -682 -682 -682 -682 -682 -682 -682
    phrase 2 * -681 -681 -681 -681 -681 -681 -681 -681 -681 -681 -681
    phrase 2 * -680 -680 -680 -680 -680 -680 -680 -680 -680 -680 -680
    phrase 2 * -679 -679 -679 -679 -679 -679 -679 -679 -679 -679 -679
    phrase 2 * -678 -678 -678 -678 -678 -678 -678 -678 -678 -678 -678
    phrase 2 * -677 -677 -677 -677 -677 -677 -677 -677 -677 -677 -677
    phrase 2 * -676 -676 -676 -676 -676 -676 -676 -676 -676 -676 -676
    phrase 2 * -675 -675 -675 -675 -675 -675 -675 -675 -675 -675 -675
    phrase 2 * -674 -674 -674 -674 -674 -674 -674 -674 -674 -674 -674
    phrase 2 * -673 -673 -673 -673 -673 -673 -673 -673 -673 -673 -673
    phrase 2 * -672 -672 -672 -672 -672 -672 -672 -672 -672 -672 -672
    phrase 2 * -671 -671 -671 -671 -671 -671 -671 -671 -671 -671 -671
    phrase 2 * -670 -670 -670 -670 -670 -670 -670 -670 -670 -670 -670
    phrase 2 * -669 -669 -669 -669 -669 -669 -669 -669 -669 -669 -669
    phrase 2 * -668 -668 -668 -668 -668 -668 -668 -668 -668 -668 -668
    phrase 2 * -667 -667 -667 -667 -667 -667 -667 -667 -667 -667 -667
    phrase 2 * -666 -666 -666 -666 -666 -666 -666 -666 -666 -666 -666
    phrase 2 * -665 -665 -665 -665 -665 -665 -665 -665 -665 -665 -665
    phrase 2 * -664 -664 -664 -664 -664 -664 -664 -664 -664 -664 -664
    phrase 2 * -663 -663 -663 -663 -663 -663 -663 -663 -663 -663 -663
    phrase 2 * -662 -662 -662 -662 -662 -662 -662 -662 -662 -662 -662
    phrase 2 * -661 -661 -661 -661 -661 -661 -661 -661 -661 -661 -661
    phrase 2 * -660 -660 -660 -660 -660 -660 -660 -660 -660 -660 -660
    phrase 2 * -659 -659 -659 -659 -659 -659 -659 -659 -659 -659 -659
    phrase 2 * -658 -658 -658 -658 -658 -658 -658 -658 -658 -658 -658
    phrase 2 * -657 -657 -657 -657 -657 -657 -657 -657 -657 -657 -657
    phrase 2 * -656 -656 -656 -656 -656 -656 -656 -656 -656 -656 -656
    phrase 2 * -655 -655 -655 -655 -655 -655 -655 -655 -655 -655 -655
    phrase 2 * -654 -654 -654 -654 -654 -654 -654 -654 -654 -654 -654
    phrase 2 * -653 -653 -653 -653 -653 -653 -653 -653 -653 -653 -653
    phrase 2 * -652 -652 -652 -652 -652 -652 -652 -652 -652 -652 -652
    phrase 2 * -651 -651 -651 -651 -651 -651 -651 -651 -651 -651 -651
    phrase 2 * -650 -650 -650 -650 -650 -650 -650 -650 -650 -650 -650
    phrase 2 * -649 -649 -649 -649 -649 -649 -649 -649 -649 -649 -649
    phrase 2 * -648 -648 -648 -648 -648 -648 -648 -648 -648 -648 -648
    phrase 2 * -647 -647 -647 -647 -647 -647 -647 -647 -647 -647 -647
    phrase 2 * -646 -646 -646 -646 -646 -646 -646 -646 -646 -646 -646
    phrase 2 * -645 -645 -645 -645 -645 -645 -645 -645 -645 -645 -645
    phrase 2 * -644 -644 -644 -644 -644 -644 -644 -644 -644 -644 -644
    phrase 2 * -643 -643 -643 -643 -643 -643 -643 -643 -643 -643 -643
    phrase 2 * -642 -642 -642 -642 -642 -642 -642 -642 -642 -642 -642
    phrase 2 * -641 -641 -641 -641 -641 -641 -641 -641 -641 -641 -641
    phrase 2 * -640 -640 -640 -640 -640 -640 -640 -640 -640 -640 -640
    phrase 2 * -639 -639 -639 -639 -639 -639 -639 -639 -639 -639 -639
    phrase 2 * -638 -638 -638 -638 -638 -638 -638 -638 -638 -638 -638
    phrase 2 * -637 -637 -637 -637 -637 -637 -637 -637 -637 -637 -637
    phrase 2 * -636 -636 -636 -636 -636 -636 -636 -636 -636 -636 -636
    phrase 2 * -635 -635 -635 -635 -635 -635 -635 -635 -635 -635 -635
    phrase 2 * -634 -634 -634 -634 -634 -634 -634 -634 -634 -634 -634
    phrase 2 * -633 -633 -633 -633 -633 -633 -633 -633 -633 -633 -633
    phrase 2 * -632 -632 -632 -632 -632 -632 -632 -632 -632 -632 -632
    phrase 2 * -631 -631 -631 -631 -631 -631 -631 -631 -631 -631 -631
    phrase 2 * -630 -630 -630 -630 -630 -630 -630 -630 -630 -630 -630
    phrase 2 * -629 -629 -629 -629 -629 -629 -629 -629 -629 -629 -629
    phrase 2 * -628 -628 -628 -628 -628 -628 -628 -628 -628 -628 -628
    phrase 2 * -627 -627 -627 -627 -627 -627 -627 -627 -627 -627 -627
    phrase 2 * -626 -626 -626 -626 -626 -626 -626 -626 -626 -626 -626
    phrase 2 * -625 -625 -625 -625 -625 -625 -625 -625 -625 -625 -625
    phrase 2 * -624 -624 -624 -624 -624 -624 -624 -624 -624 -624 -624
    phrase 2 * -623 -623 -623 -623 -623 -623 -623 -623 -623 -623 -623
    phrase 2 * -622 -622 -622 -622 -622 -622 -622 -622 -622 -622 -622
    phrase 2 * -621 -621 -621 -621 -621 -621 -621 -621 -621 -621 -621
    phrase 2 * -620 -620 -620 -620 -620 -620 -620 -620 -620 -620 -620
    phrase 2 * -619 -619 -619 -619 -619 -619 -619 -619 -619 -619 -619
    phrase 2 * -618 -618 -618 -618 -618 -618 -618 -618 -618 -618 -618
    phrase 2 * -617 -617 -617 -617 -617 -617 -617 -617 -617 -617 -617
    phrase 2 * -616 -616 -616 -616 -616 -616 -616 -616 -616 -616 -616
    phrase 2 * -615 -615 -615 -615 -615 -615 -615 -615 -615 -615 -615
    phrase 2 * -614 -614 -614 -614 -614 -614 -614 -614 -614 -614 -614
    phrase 2 * -613 -613 -613 -613 -613 -613 -613 -613 -613 -613 -613
    phrase 2 * -612 -612 -612 -612 -612 -612 -612 -612 -612 -612 -612
    phrase 2 * -611 -611 -611 -611 -611 -611 -611 -611 -611 -611 -611
    phrase 2 * -610 -610 -610 -610 -610 -610 -610 -610 -610 -610 -610
    phrase 2 * -609 -609 -609 -609 -609 -609 -609 -609 -609 -609 -609
    phrase 2 * -608 -608 -608 -608 -608 -608 -608 -608 -608 -608 -608
    phrase 2 * -607 -607 -607 -607 -607 -607 -607 -607 -607 -607 -607
    phrase 2 * -606 -606 -606 -606 -606 -606 -606 -606 -606 -606 -606
    phrase 2 * -605 -605 -605 -605 -605 -605 -605 -605 -605 -605 -605
    phrase 2 * -604 -604 -604 -604 -604 -604 -604 -604 -604 -604 -604
    phrase 2 * -603 -603 -603 -603 -603 -603 -603 -603 -603 -603 -603
    phrase 2 * -602 -602 -602 -602 -602 -602 -602 -602 -602 -602 -602
    phrase 2 * -601 -601 -601 -601 -601 -601 -601 -601 -601 -601 -601
    phrase 2 * -600 -600 -600 -600 -600 -600 -600 -600 -600 -600 -600
    phrase 2 * -599 -599 -599 -599 -599 -599 -599 -599 -599 -599 -599
    phrase 2 * -598 -598 -598 -598 -598 -598 -598 -598 -598 -598 -598
    phrase 2 * -597 -597 -597 -597 -597 -597 -597 -597 -597 -597 -597
    phrase 2 * -596 -596 -596 -596 -596 -596 -596 -596 -596 -596 -596
    phrase 2 * -595 -595 -595 -595 -595 -595 -595 -595 -595 -595 -595
    phrase 2 * -594 -594 -594 -594 -594 -594 -594 -594 -594 -594 -594
    phrase 2 * -593 -593 -593 -593 -593 -593 -593 -593 -593 -593 -593
    phrase 2 * -592 -592 -592 -592 -592 -592 -592 -592 -592 -592 -592
    phrase 2 * -591 -591 -591 -591 -591 -591 -591 -591 -591 -591 -591
    phrase 2 * -590 -590 -590 -590 -590 -590 -590 -590 -590 -590 -590
    phrase 2 * -589 -589 -589 -589 -589 -589 -589 -589 -589 -589 -589
    phrase 2 * -588 -588 -588 -588 -588 -588 -588 -588 -588 -588 -588
    phrase 2 * -587 -587 -587 -587 -587 -587 -587 -587 -587 -587 -587
    phrase 2 * -586 -586 -586 -586 -586 -586 -586 -586 -586 -586 -586
    phrase 2 * -585 -585 -585 -585 -585 -585 -585 -585 -585 -585 -585
    phrase 2 * -584 -584 -584 -584 -584 -584 -584 -584 -584 -584 -584
    phrase 2 * -583 -583 -583 -583 -583 -583 -583 -583 -583 -583 -583
    phrase 2 * -582 -582 -582 -582 -582 -582 -582 -582 -582 -582 -582
    phrase 2 * -581 -581 -581 -581 -581 -581 -581 -581 -581 -581 -581
    phrase 2 * -580 -580 -580 -580 -580 -580 -580 -580 -580 -580 -580
    phrase 2 * -579 -579 -579 -579 -579 -579 -579 -579 -579 -579 -579
    phrase 2 * -578 -578 -578 -578 -578 -578 -578 -578 -578 -578 -578
    phrase 2 * -577 -577 -577 -577 -577 -577 -577 -577 -577 -577 -577
    phrase 2 * -576 -576 -576 -576 -576 -576 -576 -576 -576 -576 -576
    phrase 2 * -575 -575 -575 -575 -575 -575 -575 -575 -575 -575 -575
    phrase 2 * -574 -574 -574 -574 -574 -574 -574 -574 -574 -574 -574
    phrase 2 * -573 -573 -573 -573 -573 -573 -573 -573 -573 -573 -573
    phrase 2 * -572 -572 -572 -572 -572 -572 -572 -572 -572 -572 -572
    phrase 2 * -571 -571 -571 -571 -571 -571 -571 -571 -571 -571 -571
    phrase 2 * -570 -570 -570 -570 -570 -570 -570 -570 -570 -570 -570
    phrase 2 * -569 -569 -569 -569 -569 -569 -569 -569 -569 -569 -569
    phrase 2 * -568 -568 -568 -568 -568 -568 -568 -568 -568 -568 -568
    phrase 2 * -567 -567 -567 -567 -567 -567 -567 -567 -567 -567 -567
    phrase 2 * -566 -566 -566 -566 -566 -566 -566 -566 -566 -566 -566
    phrase 2 * -565 -565 -565 -565 -565 -565 -565 -565 -565 -565 -565
    phrase 2 * -564 -564 -564 -564 -564 -564 -564 -564 -564 -564 -564
    phrase 2 * -563 -563 -563 -563 -563 -563 -563 -563 -563 -563 -563
    phrase 2 * -562 -562 -562 -562 -562 -562 -562 -562 -562 -562 -562
    phrase 2 * -561 -561 -561 -561 -561 -561 -561 -561 -561 -561 -561
    phrase 2 * -560 -560 -560 -560 -560 -560 -560 -560 -560 -560 -560
    phrase 2 * -559 -559 -559 -559 -559 -559 -559 -559 -559 -559 -559
    phrase 2 * -558 -558 -558 -558 -558 -558 -558 -558 -558 -558 -558
    phrase 2 * -557 -557 -557 -557 -557 -557 -557 -557 -557 -557 -557
    phrase 2 * -556 -556 -556 -556 -556 -556 -556 -556 -556 -556 -556
    phrase 2 * -555 -555 -555 -555 -555 -555 -555 -555 -555 -555 -555
    phrase 2 * -554 -554 -554 -554 -554 -554 -554 -554 -554 -554 -554
    phrase 2 * -553 -553 -553 -553 -553 -553 -553 -553 -553 -553 -553
    phrase 2 * -552 -552 -552 -552 -552 -552 -552 -552 -552 -552 -552
    phrase 2 * -551 -551 -551 -551 -551 -551 -551 -551 -551 -551 -551
    phrase 2 * -550 -550 -550 -550 -550 -550 -550 -550 -550 -550 -550
    phrase 2 * -549 -549 -549 -549 -549 -549 -549 -549 -549 -549 -549
    phrase 2 * -548 -548 -548 -548 -548 -548 -548 -548 -548 -548 -548
    phrase 2 * -547 -547 -547 -547 -547 -547 -547 -547 -547 -547 -547
    phrase 2 * -546 -546 -546 -546 -546 -546 -546 -546 -546 -546 -546
    phrase 2 * -545 -545 -545 -545 -545 -545 -545 -545 -545 -545 -545
    phrase 2 * -544 -544 -544 -544 -544 -544 -544 -544 -544 -544 -544
    phrase 2 * -543 -543 -543 -543 -543 -543 -543 -543 -543 -543 -543
    phrase 2 * -542 -542 -542 -542 -542 -542 -542 -542 -542 -542 -542
    phrase 2 * -541 -541 -541 -541 -541 -541 -541 -541 -541 -541 -541
    phrase 2 * -540 -540 -540 -540 -540 -540 -540 -540 -540 -540 -540
    phrase 2 * -539 -539 -539 -539 -539 -539 -539 -539 -539 -539 -539
    phrase 2 * -538 -538 -538 -538 -538 -538 -538 -538 -538 -538 -538
    phrase 2 * -537 -537 -537 -537 -537 -537 -537 -537 -537 -537 -537
    phrase 2 * -536 -536 -536 -536 -536 -536 -536 -536 -536 -536 -536
    phrase 2 * -535 -535 -535 -535 -535 -535 -535 -535 -535 -535 -535
    phrase 2 * -534 -534 -534 -534 -534 -534 -534 -534 -534 -534 -534
    phrase 2 * -533 -533 -533 -533 -533 -533 -533 -533 -533 -533 -533
    phrase 2 * -532 -532 -532 -532 -532 -532 -532 -532 -532 -532 -532
    phrase 2 * -531 -531 -531 -531 -531 -531 -531 -531 -531 -531 -531
    phrase 2 * -530 -530 -530 -530 -530 -530 -530 -530 -530 -530 -530
    phrase 2 * -529 -529 -529 -529 -529 -529 -529 -529 -529 -529 -529
    phrase 2 * -528 -528 -528 -528 -528 -528 -528 -528 -528 -528 -528
    phrase 2 * -527 -527 -527 -527 -527 -527 -527 -527 -527 -527 -527
    phrase 2 * -526 -526 -526 -526 -526 -526 -526 -526 -526 -526 -526
    phrase 2 * -525 -525 -525 -525 -525 -525 -525 -525 -525 -525 -525
    phrase 2 * -524 -524 -524 -524 -524 -524 -524 -524 -524 -524 -524
    phrase 2 * -523 -523 -523 -523 -523 -523 -523 -523 -523 -523 -523
    phrase 2 * -522 -522 -522 -522 -522 -522 -522 -522 -522 -522 -522
    phrase 2 * -521 -521 -521 -521 -521 -521 -521 -521 -521 -521 -521
    phrase 2 * -520 -520 -520 -520 -520 -520 -520 -520 -520 -520 -520
    phrase 2 * -519 -519 -519 -519 -519 -519 -519 -519 -519 -519 -519
    phrase 2 * -518 -518 -518 -518 -518 -518 -518 -518 -518 -518 -518
    phrase 2 * -517 -517 -517 -517 -517 -517 -517 -517 -517 -517 -517
    phrase 2 * -516 -516 -516 -516 -516 -516 -516 -516 -516 -516 -516
    phrase 2 * -515 -515 -515 -515 -515 -515 -515 -515 -515 -515 -515
    phrase 2 * -514 -514 -514 -514 -514 -514 -514 -514 -514 -514 -514
    phrase 2 * -513 -513 -513 -513 -513 -513 -513 -513 -513 -513 -513
    phrase 2 * -512 -512 -512 -512 -512 -512 -512 -512 -512 -512 -512
    phrase 2 * -511 -511 -511 -511 -511 -511 -511 -511 -511 -511 -511
    phrase 2 * -510 -510 -510 -510 -510 -510 -510 -510 -510 -510 -510
    phrase 2 * -509 -509 -509 -509 -509 -509 -509 -509 -509 -509 -509
    phrase 2 * -508 -508 -508 -508 -508 -508 -508 -508 -508 -508 -508
    phrase 2 * -507 -507 -507 -507 -507 -507 -507 -507 -507 -507 -507
    phrase 2 * -506 -506 -506 -506 -506 -506 -506 -506 -506 -506 -506
    phrase 2 * -505 -505 -505 -505 -505 -505 -505 -505 -505 -505 -505
    phrase 2 * -504 -504 -504 -504 -504 -504 -504 -504 -504 -504 -504
    phrase 2 * -503 -503 -503 -503 -503 -503 -503 -503 -503 -503 -503
    phrase 2 * -502 -502 -502 -502 -502 -502 -502 -502 -502 -502 -502
    phrase 2 * -501 -501 -501 -501 -501 -501 -501 -501 -501 -501 -501
    phrase 2 * -500 -500 -500 -500 -500 -500 -500 -500 -500 -500 -500
    phrase 2 * -499 -499 -499 -499 -499 -499 -499 -499 -499 -499 -499
    phrase 2 * -498 -498 -498 -498 -498 -498 -498 -498 -498 -498 -498
    phrase 2 * -497 -497 -497 -497 -497 -497 -497 -497 -497 -497 -497
    phrase 2 * -496 -496 -496 -496 -496 -496 -496 -496 -496 -496 -496
    phrase 2 * -495 -495 -495 -495 -495 -495 -495 -495 -495 -495 -495
    phrase 2 * -494 -494 -494 -494 -494 -494 -494 -494 -494 -494 -494
    phrase 2 * -493 -493 -493 -493 -493 -493 -493 -493 -493 -493 -493
    phrase 2 * -492 -492 -492 -492 -492 -492 -492 -492 -492 -492 -492
    phrase 2 * -491 -491 -491 -491 -491 -491 -491 -491 -491 -491 -491
    phrase 2 * -490 -490 -490 -490 -490 -490 -490 -490 -490 -490 -490
    phrase 2 * -489 -489 -489 -489 -489 -489 -489 -489 -489 -489 -489
    phrase 2 * -488 -488 -488 -488 -488 -488 -488 -488 -488 -488 -488
    phrase 2 * -487 -487 -487 -487 -487 -487 -487 -487 -487 -487 -487
    phrase 2 * -486 -486 -486 -486 -486 -486 -486 -486 -486 -486 -486
    phrase 2 * -485 -485 -485 -485 -485 -485 -485 -485 -485 -485 -485
    phrase 2 * -484 -484 -484 -484 -484 -484 -484 -484 -484 -484 -484
    phrase 2 * -483 -483 -483 -483 -483 -483 -483 -483 -483 -483 -483
    phrase 2 * -482 -482 -482 -482 -482 -482 -482 -482 -482 -482 -482
    phrase 2 * -481 -481 -481 -481 -481 -481 -481 -481 -481 -481 -481
    phrase 2 * -480 -480 -480 -480 -480 -480 -480 -480 -480 -480 -480
    phrase 2 * -479 -479 -479 -479 -479 -479 -479 -479 -479 -479 -479
    phrase 2 * -478 -478 -478 -478 -478 -478 -478 -478 -478 -478 -478
    phrase 2 * -477 -477 -477 -477 -477 -477 -477 -477 -477 -477 -477
    phrase 2 * -476 -476 -476 -476 -476 -476 -476 -476 -476 -476 -476
    phrase 2 * -475 -475 -475 -475 -475 -475 -475 -475 -475 -475 -475
    phrase 2 * -474 -474 -474 -474 -474 -474 -474 -474 -474 -474 -474
    phrase 2 * -473 -473 -473 -473 -473 -473 -473 -473 -473 -473 -473
    phrase 2 * -472 -472 -472 -472 -472 -472 -472 -472 -472 -472 -472
    phrase 2 * -471 -471 -471 -471 -471 -471 -471 -471 -471 -471 -471
    phrase 2 * -470 -470 -470 -470 -470 -470 -470 -470 -470 -470 -470
    phrase 2 * -469 -469 -469 -469 -469 -469 -469 -469 -469 -469 -469
    phrase 2 * -468 -468 -468 -468 -468 -468 -468 -468 -468 -468 -468
    phrase 2 * -467 -467 -467 -467 -467 -467 -467 -467 -467 -467 -467
    phrase 2 * -466 -466 -466 -466 -466 -466 -466 -466 -466 -466 -466
    phrase 2 * -465 -465 -465 -465 -465 -465 -465 -465 -465 -465 -465
    phrase 2 * -464 -464 -464 -464 -464 -464 -464 -464 -464 -464 -464
    phrase 2 * -463 -463 -463 -463 -463 -463 -463 -463 -463 -463 -463
    phrase 2 * -462 -462 -462 -462 -462 -462 -462 -462 -462 -462 -462
    phrase 2 * -461 -461 -461 -461 -461 -461 -461 -461 -461 -461 -461
    phrase 2 * -460 -460 -460 -460 -460 -460 -460 -460 -460 -460 -460
    phrase 2 * -459 -459 -459 -459 -459 -459 -459 -459 -459 -459 -459
    phrase 2 * -458 -458 -458 -458 -458 -458 -458 -458 -458 -458 -458
    phrase 2 * -457 -457 -457 -457 -457 -457 -457 -457 -457 -457 -457
    phrase 2 * -456 -456 -456 -456 -456 -456 -456 -456 -456 -456 -456
    phrase 2 * -455 -455 -455 -455 -455 -455 -455 -455 -455 -455 -455
    phrase 2 * -454 -454 -454 -454 -454 -454 -454 -454 -454 -454 -454
    phrase 2 * -453 -453 -453 -453 -453 -453 -453 -453 -453 -453 -453
    phrase 2 * -452 -452 -452 -452 -452 -452 -452 -452 -452 -452 -452
    phrase 2 * -451 -451 -451 -451 -451 -451 -451 -451 -451 -451 -451
    phrase 2 * -450 -450 -450 -450 -450 -450 -450 -450 -450 -450 -450
    phrase 2 * -449 -449 -449 -449 -449 -449 -449 -449 -449 -449 -449
    phrase 2 * -448 -448 -448 -448 -448 -448 -448 -448 -448 -448 -448
    phrase 2 * -447 -447 -447 -447 -447 -447 -447 -447 -447 -447 -447
    phrase 2 * -446 -446 -446 -446 -446 -446 -446 -446 -446 -446 -446
    phrase 2 * -445 -445 -445 -445 -445 -445 -445 -445 -445 -445 -445
    phrase 2 * -444 -444 -444 -444 -444 -444 -444 -444 -444 -444 -444
    phrase 2 * -443 -443 -443 -443 -443 -443 -443 -443 -443 -443 -443
    phrase 2 * -442 -442 -442 -442 -442 -442 -442 -442 -442 -442 -442
    phrase 2 * -441 -441 -441 -441 -441 -441 -441 -441 -441 -441 -441
    phrase 2 * -440 -440 -440 -440 -440 -440 -440 -440 -440 -440 -440
    phrase 2 * -439 -439 -439 -439 -439 -439 -439 -439 -439 -439 -439
    phrase 2 * -438 -438 -438 -438 -438 -438 -438 -438 -438 -438 -438
    phrase 2 * -437 -437 -437 -437 -437 -437 -437 -437 -437 -437 -437
    phrase 2 * -436 -436 -436 -436 -436 -436 -436 -436 -436 -436 -436
    phrase 2 * -435 -435 -435 -435 -435 -435 -435 -435 -435 -435 -435
    phrase 2 * -434 -434 -434 -434 -434 -434 -434 -434 -434 -434 -434
    phrase 2 * -433 -433 -433 -433 -433 -433 -433 -433 -433 -433 -433
    phrase 2 * -432 -432 -432 -432 -432 -432 -432 -432 -432 -432 -432
    phrase 2 * -431 -431 -431 -431 -431 -431 -431 -431 -431 -431 -431
    phrase 2 * -430 -430 -430 -430 -430 -430 -430 -430 -430 -430 -430
    phrase 2 * -429 -429 -429 -429 -429 -429 -429 -429 -429 -429 -429
    phrase 2 * -428 -428 -428 -428 -428 -428 -428 -428 -428 -428 -428
    phrase 2 * -427 -427 -427 -427 -427 -427 -427 -427 -427 -427 -427
    phrase 2 * -426 -426 -426 -426 -426 -426 -426 -426 -426 -426 -426
    phrase 2 * -425 -425 -425 -425 -425 -425 -425 -425 -425 -425 -425
    phrase 2 * -424 -424 -424 -424 -424 -424 -424 -424 -424 -424 -424
    phrase 2 * -423 -423 -423 -423 -423 -423 -423 -423 -423 -423 -423
    phrase 2 * -422 -422 -422 -422 -422 -422 -422 -422 -422 -422 -422
    phrase 2 * -421 -421 -421 -421 -421 -421 -421 -421 -421 -421 -421
    phrase 2 * -420 -420 -420 -420 -420 -420 -420 -420 -420 -420 -420
    phrase 2 * -419 -419 -419 -419 -419 -419 -419 -419 -419 -419 -419
    phrase 2 * -418 -418 -418 -418 -418 -418 -418 -418 -418 -418 -418
    phrase 2 * -417 -417 -417 -417 -417 -417 -417 -417 -417 -417 -417
    phrase 2 * -416 -416 -416 -416 -416 -416 -416 -416 -416 -416 -416
    phrase 2 * -415 -415 -415 -415 -415 -415 -415 -415 -415 -415 -415
    phrase 2 * -414 -414 -414 -414 -414 -414 -414 -414 -414 -414 -414
    phrase 2 * -413 -413 -413 -413 -413 -413 -413 -413 -413 -413 -413
    phrase 2 * -412 -412 -412 -412 -412 -412 -412 -412 -412 -412 -412
    phrase 2 * -411 -411 -411 -411 -411 -411 -411 -411 -411 -411 -411
    phrase 2 * -410 -410 -410 -410 -410 -410 -410 -410 -410 -410 -410
    phrase 2 * -409 -409 -409 -409 -409 -409 -409 -409 -409 -409 -409
    phrase 2 * -408 -408 -408 -408 -408 -408 -408 -408 -408 -408 -408
    phrase 2 * -407 -407 -407 -407 -407 -407 -407 -407 -407 -407 -407
    phrase 2 * -406 -406 -406 -406 -406 -406 -406 -406 -406 -406 -406
    phrase 2 * -405 -405 -405 -405 -405 -405 -405 -405 -405 -405 -405
    phrase 2 * -404 -404 -404 -404 -404 -404 -404 -404 -404 -404 -404
    phrase 2 * -403 -403 -403 -403 -403 -403 -403 -403 -403 -403 -403
    phrase 2 * -402 -402 -402 -402 -402 -402 -402 -402 -402 -402 -402
    phrase 2 * -401 -401 -401 -401 -401 -401 -401 -401 -401 -401 -401
    phrase 2 * -400 -400 -400 -400 -400 -400 -400 -400 -400 -400 -400
    phrase 2 * -399 -399 -399 -399 -399 -399 -399 -399 -399 -399 -399
    phrase 2 * -398 -398 -398 -398 -398 -398 -398 -398 -398 -398 -398
    phrase 2 * -397 -397 -397 -397 -397 -397 -397 -397 -397 -397 -397
    phrase 2 * -396 -396 -396 -396 -396 -396 -396 -396 -396 -396 -396
    phrase 2 * -395 -395 -395 -395 -395 -395 -395 -395 -395 -395 -395
    phrase 2 * -394 -394 -394 -394 -394 -394 -394 -394 -394 -394 -394
    phrase 2 * -393 -393 -393 -393 -393 -393 -393 -393 -393 -393 -393
    phrase 2 * -392 -392 -392 -392 -392 -392 -392 -392 -392 -392 -392
    phrase 2 * -391 -391 -391 -391 -391 -391 -391 -391 -391 -391 -391
    phrase 2 * -390 -390 -390 -390 -390 -390 -390 -390 -390 -390 -390
    phrase 2 * -389 -389 -389 -389 -389 -389 -389 -389 -389 -389 -389
    phrase 2 * -388 -388 -388 -388 -388 -388 -388 -388 -388 -388 -388
    phrase 2 * -387 -387 -387 -387 -387 -387 -387 -387 -387 -387 -387
    phrase 2 * -386 -386 -386 -386 -386 -386 -386 -386 -386 -386 -386
    phrase 2 * -385 -385 -385 -385 -385 -385 -385 -385 -385 -385 -385
    phrase 2 * -384 -384 -384 -384 -384 -384 -384 -384 -384 -384 -384
    phrase 2 * -383 -383 -383 -383 -383 -383 -383 -383 -383 -383 -383
    phrase 2 * -382 -382 -382 -382 -382 -382 -382 -382 -382 -382 -382
    phrase 2 * -381 -381 -381 -381 -381 -381 -381 -381 -381 -381 -381
    phrase 2 * -380 -380 -380 -380 -380 -380 -380 -380 -380 -380 -380
    phrase 2 * -379 -379 -379 -379 -379 -379 -379 -379 -379 -379 -379
    phrase 2 * -378 -378 -378 -378 -378 -378 -378 -378 -378 -378 -378
    phrase 2 * -377 -377 -377 -377 -377 -377 -377 -377 -377 -377 -377
    phrase 2 * -376 -376 -376 -376 -376 -376 -376 -376 -376 -376 -376
    phrase 2 * -375 -375 -375 -375 -375 -375 -375 -375 -375 -375 -375
    phrase 2 * -374 -374 -374 -374 -374 -374 -374 -374 -374 -374 -374
    phrase 2 * -373 -373 -373 -373 -373 -373 -373 -373 -373 -373 -373
    phrase 2 * -372 -372 -372 -372 -372 -372 -372 -372 -372 -372 -372
    phrase 2 * -371 -371 -371 -371 -371 -371 -371 -371 -371 -371 -371
    phrase 2 * -370 -370 -370 -370 -370 -370 -370 -370 -370 -370 -370
    phrase 2 * -369 -369 -369 -369 -369 -369 -369 -369 -369 -369 -369
    phrase 2 * -368 -368 -368 -368 -368 -368 -368 -368 -368 -368 -368
    phrase 2 * -367 -367 -367 -367 -367 -367 -367 -367 -367 -367 -367
    phrase 2 * -366 -366 -366 -366 -366 -366 -366 -366 -366 -366 -366
    phrase 2 * -365 -365 -365 -365 -365 -365 -365 -365 -365 -365 -365
    phrase 2 * -364 -364 -364 -364 -364 -364 -364 -364 -364 -364 -364
    phrase 2 * -363 -363 -363 -363 -363 -363 -363 -363 -363 -363 -363
    phrase 2 * -362 -362 -362 -362 -362 -362 -362 -362 -362 -362 -362
    phrase 2 * -361 -361 -361 -361 -361 -361 -361 -361 -361 -361 -361
    phrase 2 * -360 -360 -360 -360 -360 -360 -360 -360 -360 -360 -360
    phrase 2 * -359 -359 -359 -359 -359 -359 -359 -359 -359 -359 -359
    phrase 2 * -358 -358 -358 -358 -358 -358 -358 -358 -358 -358 -358
    phrase 2 * -357 -357 -357 -357 -357 -357 -357 -357 -357 -357 -357
    phrase 2 * -356 -356 -356 -356 -356 -356 -356 -356 -356 -356 -356
    phrase 2 * -355 -355 -355 -355 -355 -355 -355 -355 -355 -355 -355
    phrase 2 * -354 -354 -354 -354 -354 -354 -354 -354 -354 -354 -354
    phrase 2 * -353 -353 -353 -353 -353 -353 -353 -353 -353 -353 -353
    phrase 2 * -352 -352 -352 -352 -352 -352 -352 -352 -352 -352 -352
    phrase 2 * -351 -351 -351 -351 -351 -351 -351 -351 -351 -351 -351
    phrase 2 * -350 -350 -350 -350 -350 -350 -350 -350 -350 -350 -350
    phrase 2 * -349 -349 -349 -349 -349 -349 -349 -349 -349 -349 -349
    phrase 2 * -348 -348 -348 -348 -348 -348 -348 -348 -348 -348 -348
    phrase 2 * -347 -347 -347 -347 -347 -347 -347 -347 -347 -347 -347
    phrase 2 * -346 -346 -346 -346 -346 -346 -346 -346 -346 -346 -346
    phrase 2 * -345 -345 -345 -345 -345 -345 -345 -345 -345 -345 -345
    phrase 2 * -344 -344 -344 -344 -344 -344 -344 -344 -344 -344 -344
    phrase 2 * -343 -343 -343 -343 -343 -343 -343 -343 -343 -343 -343
    phrase 2 * -342 -342 -342 -342 -342 -342 -342 -342 -342 -342 -342
    phrase 2 * -341 -341 -341 -341 -341 -341 -341 -341 -341 -341 -341
    phrase 2 * -340 -340 -340 -340 -340 -340 -340 -340 -340 -340 -340
    phrase 2 * -339 -339 -339 -339 -339 -339 -339 -339 -339 -339 -339
    phrase 2 * -338 -338 -338 -338 -338 -338 -338 -338 -338 -338 -338
    phrase 2 * -337 -337 -337 -337 -337 -337 -337 -337 -337 -337 -337
    phrase 2 * -336 -336 -336 -336 -336 -336 -336 -336 -336 -336 -336
    phrase 2 * -335 -335 -335 -335 -335 -335 -335 -335 -335 -335 -335
    phrase 2 * -334 -334 -334 -334 -334 -334 -334 -334 -334 -334 -334
    phrase 2 * -333 -333 -333 -333 -333 -333 -333 -333 -333 -333 -333
    phrase 2 * -332 -332 -332 -332 -332 -332 -332 -332 -332 -332 -332
    phrase 2 * -331 -331 -331 -331 -331 -331 -331 -331 -331 -331 -331
    phrase 2 * -330 -330 -330 -330 -330 -330 -330 -330 -330 -330 -330
    phrase 2 * -329 -329 -329 -329 -329 -329 -329 -329 -329 -329 -329
    phrase 2 * -328 -328 -328 -328 -328 -328 -328 -328 -328 -328 -328
    phrase 2 * -327 -327 -327 -327 -327 -327 -327 -327 -327 -327 -327
    phrase 2 * -326 -326 -326 -326 -326 -326 -326 -326 -326 -326 -326
    phrase 2 * -325 -325 -325 -325 -325 -325 -325 -325 -325 -325 -325
    phrase 2 * -324 -324 -324 -324 -324 -324 -324 -324 -324 -324 -324
    phrase 2 * -323 -323 -323 -323 -323 -323 -323 -323 -323 -323 -323
    phrase 2 * -322 -322 -322 -322 -322 -322 -322 -322 -322 -322 -322
    phrase 2 * -321 -321 -321 -321 -321 -321 -321 -321 -321 -321 -321
    phrase 2 * -320 -320 -320 -320 -320 -320 -320 -320 -320 -320 -320
    phrase 2 * -319 -319 -319 -319 -319 -319 -319 -319 -319 -319 -319
    phrase 2 * -318 -318 -318 -318 -318 -318 -318 -318 -318 -318 -318
    phrase 2 * -317 -317 -317 -317 -317 -317 -317 -317 -317 -317 -317
    phrase 2 * -316 -316 -316 -316 -316 -316 -316 -316 -316 -316 -316
    phrase 2 * -315 -315 -315 -315 -315 -315 -315 -315 -315 -315 -315
    phrase 2 * -314 -314 -314 -314 -314 -314 -314 -314 -314 -314 -314
    phrase 2 * -313 -313 -313 -313 -313 -313 -313 -313 -313 -313 -313
    phrase 2 * -312 -312 -312 -312 -312 -312 -312 -312 -312 -312 -312
    phrase 2 * -311 -311 -311 -311 -311 -311 -311 -311 -311 -311 -311
    phrase 2 * -310 -310 -310 -310 -310 -310 -310 -310 -310 -310 -310
    phrase 2 * -309 -309 -309 -309 -309 -309 -309 -309 -309 -309 -309
    phrase 2 * -308 -308 -308 -308 -308 -308 -308 -308 -308 -308 -308
    phrase 2 * -307 -307 -307 -307 -307 -307 -307 -307 -307 -307 -307
    phrase 2 * -306 -306 -306 -306 -306 -306 -306 -306 -306 -306 -306
    phrase 2 * -305 -305 -305 -305 -305 -305 -305 -305 -305 -305 -305
    phrase 2 * -304 -304 -304 -304 -304 -304 -304 -304 -304 -304 -304
    phrase 2 * -303 -303 -303 -303 -303 -303 -303 -303 -303 -303 -303
    phrase 2 * -302 -302 -302 -302 -302 -302 -302 -302 -302 -302 -302
    phrase 2 * -301 -301 -301 -301 -301 -301 -301 -301 -301 -301 -301
    phrase 2 * -300 -300 -300 -300 -300 -300 -300 -300 -300 -300 -300
    phrase 2 * -299 -299 -299 -299 -299 -299 -299 -299 -299 -299 -299
    phrase 2 * -298 -298 -298 -298 -298 -298 -298 -298 -298 -298 -298
    phrase 2 * -297 -297 -297 -297 -297 -297 -297 -297 -297 -297 -297
    phrase 2 * -296 -296 -296 -296 -296 -296 -296 -296 -296 -296 -296
    phrase 2 * -295 -295 -295 -295 -295 -295 -295 -295 -295 -295 -295
    phrase 2 * -294 -294 -294 -294 -294 -294 -294 -294 -294 -294 -294
    phrase 2 * -293 -293 -293 -293 -293 -293 -293 -293 -293 -293 -293
    phrase 2 * -292 -292 -292 -292 -292 -292 -292 -292 -292 -292 -292
    phrase 2 * -291 -291 -291 -291 -291 -291 -291 -291 -291 -291 -291
    phrase 2 * -290 -290 -290 -290 -290 -290 -290 -290 -290 -290 -290
    phrase 2 * -289 -289 -289 -289 -289 -289 -289 -289 -289 -289 -289
    phrase 2 * -288 -288 -288 -288 -288 -288 -288 -288 -288 -288 -288
    phrase 2 * -287 -287 -287 -287 -287 -287 -287 -287 -287 -287 -287
    phrase 2 * -286 -286 -286 -286 -286 -286 -286 -286 -286 -286 -286
    phrase 2 * -285 -285 -285 -285 -285 -285 -285 -285 -285 -285 -285
    phrase 2 * -284 -284 -284 -284 -284 -284 -284 -284 -284 -284 -284
    phrase 2 * -283 -283 -283 -283 -283 -283 -283 -283 -283 -283 -283
    phrase 2 * -282 -282 -282 -282 -282 -282 -282 -282 -282 -282 -282
    phrase 2 * -281 -281 -281 -281 -281 -281 -281 -281 -281 -281 -281
    phrase 2 * -280 -280 -280 -280 -280 -280 -280 -280 -280 -280 -280
    phrase 2 * -279 -279 -279 -279 -279 -279 -279 -279 -279 -279 -279
    phrase 2 * -278 -278 -278 -278 -278 -278 -278 -278 -278 -278 -278
    phrase 2 * -277 -277 -277 -277 -277 -277 -277 -277 -277 -277 -277
    phrase 2 * -276 -276 -276 -276 -276 -276 -276 -276 -276 -276 -276
    phrase 2 * -275 -275 -275 -275 -275 -275 -275 -275 -275 -275 -275
    phrase 2 * -274 -274 -274 -274 -274 -274 -274 -274 -274 -274 -274
    phrase 2 * -273 -273 -273 -273 -273 -273 -273 -273 -273 -273 -273
    phrase 2 * -272 -272 -272 -272 -272 -272 -272 -272 -272 -272 -272
    phrase 2 * -271 -271 -271 -271 -271 -271 -271 -271 -271 -271 -271
    phrase 2 * -270 -270 -270 -270 -270 -270 -270 -270 -270 -270 -270
    phrase 2 * -269 -269 -269 -269 -269 -269 -269 -269 -269 -269 -269
    phrase 2 * -268 -268 -268 -268 -268 -268 -268 -268 -268 -268 -268
    phrase 2 * -267 -267 -267 -267 -267 -267 -267 -267 -267 -267 -267
    phrase 2 * -266 -266 -266 -266 -266 -266 -266 -266 -266 -266 -266
    phrase 2 * -265 -265 -265 -265 -265 -265 -265 -265 -265 -265 -265
    phrase 2 * -264 -264 -264 -264 -264 -264 -264 -264 -264 -264 -264
    phrase 2 * -263 -263 -263 -263 -263 -263 -263 -263 -263 -263 -263
    phrase 2 * -262 -262 -262 -262 -262 -262 -262 -262 -262 -262 -262
    phrase 2 * -261 -261 -261 -261 -261 -261 -261 -261 -261 -261 -261
    phrase 2 * -260 -260 -260 -260 -260 -260 -260 -260 -260 -260 -260
    phrase 2 * -259 -259 -259 -259 -259 -259 -259 -259 -259 -259 -259
    phrase 2 * -258 -258 -258 -258 -258 -258 -258 -258 -258 -258 -258
    phrase 2 * -257 -257 -257 -257 -257 -257 -257 -257 -257 -257 -257
    phrase 2 * -256 -256 -256 -256 -256 -256 -256 -256 -256 -256 -256
    phrase 2 * -255 -255 -255 -255 -255 -255 -255 -255 -255 -255 -255
    phrase 2 * -254 -254 -254 -254 -254 -254 -254 -254 -254 -254 -254
    phrase 2 * -253 -253 -253 -253 -253 -253 -253 -253 -253 -253 -253
    phrase 2 * -252 -252 -252 -252 -252 -252 -252 -252 -252 -252 -252
    phrase 2 * -251 -251 -251 -251 -251 -251 -251 -251 -251 -251 -251
    phrase 2 * -250 -250 -250 -250 -250 -250 -250 -250 -250 -250 -250
    phrase 2 * -249 -249 -249 -249 -249 -249 -249 -249 -249 -249 -249
    phrase 2 * -248 -248 -248 -248 -248 -248 -248 -248 -248 -248 -248
    phrase 2 * -247 -247 -247 -247 -247 -247 -247 -247 -247 -247 -247
    phrase 2 * -246 -246 -246 -246 -246 -246 -246 -246 -246 -246 -246
    phrase 2 * -245 -245 -245 -245 -245 -245 -245 -245 -245 -245 -245
    phrase 2 * -244 -244 -244 -244 -244 -244 -244 -244 -244 -244 -244
    phrase 2 * -243 -243 -243 -243 -243 -243 -243 -243 -243 -243 -243
    phrase 2 * -242 -242 -242 -242 -242 -242 -242 -242 -242 -242 -242
    phrase 2 * -241 -241 -241 -241 -241 -241 -241 -241 -241 -241 -241
    phrase 2 * -240 -240 -240 -240 -240 -240 -240 -240 -240 -240 -240
    phrase 2 * -239 -239 -239 -239 -239 -239 -239 -239 -239 -239 -239
    phrase 2 * -238 -238 -238 -238 -238 -238 -238 -238 -238 -238 -238
    phrase 2 * -237 -237 -237 -237 -237 -237 -237 -237 -237 -237 -237
    phrase 2 * -236 -236 -236 -236 -236 -236 -236 -236 -236 -236 -236
    phrase 2 * -235 -235 -235 -235 -235 -235 -235 -235 -235 -235 -235
    phrase 2 * -234 -234 -234 -234 -234 -234 -234 -234 -234 -234 -234
    phrase 2 * -233 -233 -233 -233 -233 -233 -233 -233 -233 -233 -233
    phrase 2 * -232 -232 -232 -232 -232 -232 -232 -232 -232 -232 -232
    phrase 2 * -231 -231 -231 -231 -231 -231 -231 -231 -231 -231 -231
    phrase 2 * -230 -230 -230 -230 -230 -230 -230 -230 -230 -230 -230
    phrase 2 * -229 -229 -229 -229 -229 -229 -229 -229 -229 -229 -229
    phrase 2 * -228 -228 -228 -228 -228 -228 -228 -228 -228 -228 -228
    phrase 2 * -227 -227 -227 -227 -227 -227 -227 -227 -227 -227 -227
    phrase 2 * -226 -226 -226 -226 -226 -226 -226 -226 -226 -226 -226
    phrase 2 * -225 -225 -225 -225 -225 -225 -225 -225 -225 -225 -225
    phrase 2 * -224 -224 -224 -224 -224 -224 -224 -224 -224 -224 -224
    phrase 2 * -223 -223 -223 -223 -223 -223 -223 -223 -223 -223 -223
    phrase 2 * -222 -222 -222 -222 -222 -222 -222 -222 -222 -222 -222
    phrase 2 * -221 -221 -221 -221 -221 -221 -221 -221 -221 -221 -221
    phrase 2 * -220 -220 -220 -220 -220 -220 -220 -220 -220 -220 -220
    phrase 2 * -219 -219 -219 -219 -219 -219 -219 -219 -219 -219 -219
    phrase 2 * -218 -218 -218 -218 -218 -218 -218 -218 -218 -218 -218
    phrase 2 * -217 -217 -217 -217 -217 -217 -217 -217 -217 -217 -217
    phrase 2 * -216 -216 -216 -216 -216 -216 -216 -216 -216 -216 -216
    phrase 2 * -215 -215 -215 -215 -215 -215 -215 -215 -215 -215 -215
    phrase 2 * -214 -214 -214 -214 -214 -214 -214 -214 -214 -214 -214
    phrase 2 * -213 -213 -213 -213 -213 -213 -213 -213 -213 -213 -213
    phrase 2 * -212 -212 -212 -212 -212 -212 -212 -212 -212 -212 -212
    phrase 2 * -211 -211 -211 -211 -211 -211 -211 -211 -211 -211 -211
    phrase 2 * -210 -210 -210 -210 -210 -210 -210 -210 -210 -210 -210
    phrase 2 * -209 -209 -209 -209 -209 -209 -209 -209 -209 -209 -209
    phrase 2 * -208 -208 -208 -208 -208 -208 -208 -208 -208 -208 -208
    phrase 2 * -207 -207 -207 -207 -207 -207 -207 -207 -207 -207 -207
    phrase 2 * -206 -206 -206 -206 -206 -206 -206 -206 -206 -206 -206
    phrase 2 * -205 -205 -205 -205 -205 -205 -205 -205 -205 -205 -205
    phrase 2 * -204 -204 -204 -204 -204 -204 -204 -204 -204 -204 -204
    phrase 2 * -203 -203 -203 -203 -203 -203 -203 -203 -203 -203 -203
    phrase 2 * -202 -202 -202 -202 -202 -202 -202 -202 -202 -202 -202
    phrase 2 * -201 -201 -201 -201 -201 -201 -201 -201 -201 -201 -201
    phrase 2 * -200 -200 -200 -200 -200 -200 -200 -200 -200 -200 -200
    phrase 2 * -199 -199 -199 -199 -199 -199 -199 -199 -199 -199 -199
    phrase 2 * -198 -198 -198 -198 -198 -198 -198 -198 -198 -198 -198
    phrase 2 * -197 -197 -197 -197 -197 -197 -197 -197 -197 -197 -197
    phrase 2 * -196 -196 -196 -196 -196 -196 -196 -196 -196 -196 -196
    phrase 2 * -195 -195 -195 -195 -195 -195 -195 -195 -195 -195 -195
    phrase 2 * -194 -194 -194 -194 -194 -194 -194 -194 -194 -194 -194
    phrase 2 * -193 -193 -193 -193 -193 -193 -193 -193 -193 -193 -193
    phrase 2 * -192 -192 -192 -192 -192 -192 -192 -192 -192 -192 -192
    phrase 2 * -191 -191 -191 -191 -191 -191 -191 -191 -191 -191 -191
    phrase 2 * -190 -190 -190 -190 -190 -190 -190 -190 -190 -190 -190
    phrase 2 * -189 -189 -189 -189 -189 -189 -189 -189 -189 -189 -189
    phrase 2 * -188 -188 -188 -188 -188 -188 -188 -188 -188 -188 -188
    phrase 2 * -187 -187 -187 -187 -187 -187 -187 -187 -187 -187 -187
    phrase 2 * -186 -186 -186 -186 -186 -186 -186 -186 -186 -186 -186
    phrase 2 * -185 -185 -185 -185 -185 -185 -185 -185 -185 -185 -185
    phrase 2 * -184 -184 -184 -184 -184 -184 -184 -184 -184 -184 -184
    phrase 2 * -183 -183 -183 -183 -183 -183 -183 -183 -183 -183 -183
    phrase 2 * -182 -182 -182 -182 -182 -182 -182 -182 -182 -182 -182
    phrase 2 * -181 -181 -181 -181 -181 -181 -181 -181 -181 -181 -181
    phrase 2 * -180 -180 -180 -180 -180 -180 -180 -180 -180 -180 -180
    phrase 2 * -179 -179 -179 -179 -179 -179 -179 -179 -179 -179 -179
    phrase 2 * -178 -178 -178 -178 -178 -178 -178 -178 -178 -178 -178
    phrase 2 * -177 -177 -177 -177 -177 -177 -177 -177 -177 -177 -177
    phrase 2 * -176 -176 -176 -176 -176 -176 -176 -176 -176 -176 -176
    phrase 2 * -175 -175 -175 -175 -175 -175 -175 -175 -175 -175 -175
    phrase 2 * -174 -174 -174 -174 -174 -174 -174 -174 -174 -174 -174
    phrase 2 * -173 -173 -173 -173 -173 -173 -173 -173 -173 -173 -173
    phrase 2 * -172 -172 -172 -172 -172 -172 -172 -172 -172 -172 -172
    phrase 2 * -171 -171 -171 -171 -171 -171 -171 -171 -171 -171 -171
    phrase 2 * -170 -170 -170 -170 -170 -170 -170 -170 -170 -170 -170
    phrase 2 * -169 -169 -169 -169 -169 -169 -169 -169 -169 -169 -169
    phrase 2 * -168 -168 -168 -168 -168 -168 -168 -168 -168 -168 -168
    phrase 2 * -167 -167 -167 -167 -167 -167 -167 -167 -167 -167 -167
    phrase 2 * -166 -166 -166 -166 -166 -166 -166 -166 -166 -166 -166
    phrase 2 * -165 -165 -165 -165 -165 -165 -165 -165 -165 -165 -165
    phrase 2 * -164 -164 -164 -164 -164 -164 -164 -164 -164 -164 -164
    phrase 2 * -163 -163 -163 -163 -163 -163 -163 -163 -163 -163 -163
    phrase 2 * -162 -162 -162 -162 -162 -162 -162 -162 -162 -162 -162
    phrase 2 * -161 -161 -161 -161 -161 -161 -161 -161 -161 -161 -161
    phrase 2 * -160 -160 -160 -160 -160 -160 -160 -160 -160 -160 -160
    phrase 2 * -159 -159 -159 -159 -159 -159 -159 -159 -159 -159 -159
    phrase 2 * -158 -158 -158 -158 -158 -158 -158 -158 -158 -158 -158
    phrase 2 * -157 -157 -157 -157 -157 -157 -157 -157 -157 -157 -157
    phrase 2 * -156 -156 -156 -156 -156 -156 -156 -156 -156 -156 -156
    phrase 2 * -155 -155 -155 -155 -155 -155 -155 -155 -155 -155 -155
    phrase 2 * -154 -154 -154 -154 -154 -154 -154 -154 -154 -154 -154
    phrase 2 * -153 -153 -153 -153 -153 -153 -153 -153 -153 -153 -153
    phrase 2 * -152 -152 -152 -152 -152 -152 -152 -152 -152 -152 -152
    phrase 2 * -151 -151 -151 -151 -151 -151 -151 -151 -151 -151 -151
    phrase 2 * -150 -150 -150 -150 -150 -150 -150 -150 -150 -150 -150
    phrase 2 * -149 -149 -149 -149 -149 -149 -149 -149 -149 -149 -149
    phrase 2 * -148 -148 -148 -148 -148 -148 -148 -148 -148 -148 -148
    phrase 2 * -147 -147 -147 -147 -147 -147 -147 -147 -147 -147 -147
    phrase 2 * -146 -146 -146 -146 -146 -146 -146 -146 -146 -146 -146
    phrase 2 * -145 -145 -145 -145 -145 -145 -145 -145 -145 -145 -145
    phrase 2 * -144 -144 -144 -144 -144 -144 -144 -144 -144 -144 -144
    phrase 2 * -143 -143 -143 -143 -143 -143 -143 -143 -143 -143 -143
    phrase 2 * -142 -142 -142 -142 -142 -142 -142 -142 -142 -142 -142
    phrase 2 * -141 -141 -141 -141 -141 -141 -141 -141 -141 -141 -141
    phrase 2 * -140 -140 -140 -140 -140 -140 -140 -140 -140 -140 -140
    phrase 2 * -139 -139 -139 -139 -139 -139 -139 -139 -139 -139 -139
    phrase 2 * -138 -138 -138 -138 -138 -138 -138 -138 -138 -138 -138
    phrase 2 * -137 -137 -137 -137 -137 -137 -137 -137 -137 -137 -137
    phrase 2 * -136 -136 -136 -136 -136 -136 -136 -136 -136 -136 -136
    phrase 2 * -135 -135 -135 -135 -135 -135 -135 -135 -135 -135 -135
    phrase 2 * -134 -134 -134 -134 -134 -134 -134 -134 -134 -134 -134
    phrase 2 * -133 -133 -133 -133 -133 -133 -133 -133 -133 -133 -133
    phrase 2 * -132 -132 -132 -132 -132 -132 -132 -132 -132 -132 -132
    phrase 2 * -131 -131 -131 -131 -131 -131 -131 -131 -131 -131 -131
    phrase 2 * -130 -130 -130 -130 -130 -130 -130 -130 -130 -130 -130
    phrase 2 * -129 -129 -129 -129 -129 -129 -129 -129 -129 -129 -129
    phrase 2 * -128 -128 -128 -128 -128 -128 -128 -128 -128 -128 -128
    phrase 2 * -127 -127 -127 -127 -127 -127 -127 -127 -127 -127 -127
    phrase 2 * -126 -126 -126 -126 -126 -126 -126 -126 -126 -126 -126
    phrase 2 * -125 -125 -125 -125 -125 -125 -125 -125 -125 -125 -125
    phrase 2 * -124 -124 -124 -124 -124 -124 -124 -124 -124 -124 -124
    phrase 2 * -123 -123 -123 -123 -123 -123 -123 -123 -123 -123 -123
    phrase 2 * -122 -122 -122 -122 -122 -122 -122 -122 -122 -122 -122
    phrase 2 * -121 -121 -121 -121 -121 -121 -121 -121 -121 -121 -121
    phrase 2 * -120 -120 -120 -120 -120 -120 -120 -120 -120 -120 -120
    phrase 2 * -119 -119 -119 -119 -119 -119 -119 -119 -119 -119 -119
    phrase 2 * -118 -118 -118 -118 -118 -118 -118 -118 -118 -118 -118
    phrase 2 * -117 -117 -117 -117 -117 -117 -117 -117 -117 -117 -117
    phrase 2 * -116 -116 -116 -116 -116 -116 -116 -116 -116 -116 -116
    phrase 2 * -115 -115 -115 -115 -115 -115 -115 -115 -115 -115 -115
    phrase 2 * -114 -114 -114 -114 -114 -114 -114 -114 -114 -114 -114
    phrase 2 * -113 -113 -113 -113 -113 -113 -113 -113 -113 -113 -113
    phrase 2 * -112 -112 -112 -112 -112 -112 -112 -112 -112 -112 -112
    phrase 2 * -111 -111 -111 -111 -111 -111 -111 -111 -111 -111 -111
    phrase 2 * -110 -110 -110 -110 -110 -110 -110 -110 -110 -110 -110
    phrase 2 * -109 -109 -109 -109 -109 -109 -109 -109 -109 -109 -109
    phrase 2 * -108 -108 -108 -108 -108 -108 -108 -108 -108 -108 -108
    phrase 2 * -107 -107 -107 -107 -107 -107 -107 -107 -107 -107 -107
    phrase 2 * -106 -106 -106 -106 -106 -106 -106 -106 -106 -106 -106
    phrase 2 * -105 -105 -105 -105 -105 -105 -105 -105 -105 -105 -105
    phrase 2 * -104 -104 -104 -104 -104 -104 -104 -104 -104 -104 -104
    phrase 2 * -103 -103 -103 -103 -103 -103 -103 -103 -103 -103 -103
    phrase 2 * -102 -102 -102 -102 -102 -102 -102 -102 -102 -102 -102
    phrase 2 * -101 -101 -101 -101 -101 -101 -101 -101 -101 -101 -101
    phrase 2 * -100 -100 -100 -100 -100 -100 -100 -100 -100 -100 -100
    phrase 2 * -99 -99 -99 -99 -99 -99 -99 -99 -99 -99 -99
    phrase 2 * -98 -98 -98 -98 -98 -98 -98 -98 -98 -98 -98
    phrase 2 * -97 -97 -97 -97 -97 -97 -97 -97 -97 -97 -97
    phrase 2 * -96 -96 -96 -96 -96 -96 -96 -96 -96 -96 -96
    phrase 2 * -95 -95 -95 -95 -95 -95 -95 -95 -95 -95 -95
    phrase 2 * -94 -94 -94 -94 -94 -94 -94 -94 -94 -94 -94
    phrase 2 * -93 -93 -93 -93 -93 -93 -93 -93 -93 -93 -93
    phrase 2 * -92 -92 -92 -92 -92 -92 -92 -92 -92 -92 -92
    phrase 2 * -91 -91 -91 -91 -91 -91 -91 -91 -91 -91 -91
    phrase 2 * -90 -90 -90 -90 -90 -90 -90 -90 -90 -90 -90
    phrase 2 * -89 -89 -89 -89 -89 -89 -89 -89 -89 -89 -89
    phrase 2 * -88 -88 -88 -88 -88 -88 -88 -88 -88 -88 -88
    phrase 2 * -87 -87 -87 -87 -87 -87 -87 -87 -87 -87 -87
    phrase 2 * -86 -86 -86 -86 -86 -86 -86 -86 -86 -86 -86
    phrase 2 * -85 -85 -85 -85 -85 -85 -85 -85 -85 -85 -85
    phrase 2 * -84 -84 -84 -84 -84 -84 -84 -84 -84 -84 -84
    phrase 2 * -83 -83 -83 -83 -83 -83 -83 -83 -83 -83 -83
    phrase 2 * -82 -82 -82 -82 -82 -82 -82 -82 -82 -82 -82
    phrase 2 * -81 -81 -81 -81 -81 -81 -81 -81 -81 -81 -81
    phrase 2 * -80 -80 -80 -80 -80 -80 -80 -80 -80 -80 -80
    phrase 2 * -79 -79 -79 -79 -79 -79 -79 -79 -79 -79 -79
    phrase 2 * -78 -78 -78 -78 -78 -78 -78 -78 -78 -78 -78
    phrase 2 * -77 -77 -77 -77 -77 -77 -77 -77 -77 -77 -77
    phrase 2 * -76 -76 -76 -76 -76 -76 -76 -76 -76 -76 -76
    phrase 2 * -75 -75 -75 -75 -75 -75 -75 -75 -75 -75 -75
    phrase 2 * -74 -74 -74 -74 -74 -74 -74 -74 -74 -74 -74
    phrase 2 * -73 -73 -73 -73 -73 -73 -73 -73 -73 -73 -73
    phrase 2 * -72 -72 -72 -72 -72 -72 -72 -72 -72 -72 -72
    phrase 2 * -71 -71 -71 -71 -71 -71 -71 -71 -71 -71 -71
    phrase 2 * -70 -70 -70 -70 -70 -70 -70 -70 -70 -70 -70
    phrase 2 * -69 -69 -69 -69 -69 -69 -69 -69 -69 -69 -69
    phrase 2 * -68 -68 -68 -68 -68 -68 -68 -68 -68 -68 -68
    phrase 2 * -67 -67 -67 -67 -67 -67 -67 -67 -67 -67 -67
    phrase 2 * -66 -66 -66 -66 -66 -66 -66 -66 -66 -66 -66
    phrase 2 * -65 -65 -65 -65 -65 -65 -65 -65 -65 -65 -65
    phrase 2 * -64 -64 -64 -64 -64 -64 -64 -64 -64 -64 -64
    phrase 2 * -63 -63 -63 -63 -63 -63 -63 -63 -63 -63 -63
    phrase 2 * -62 -62 -62 -62 -62 -62 -62 -62 -62 -62 -62
    phrase 2 * -61 -61 -61 -61 -61 -61 -61 -61 -61 -61 -61
    phrase 2 * -60 -60 -60 -60 -60 -60 -60 -60 -60 -60 -60
    phrase 2 * -59 -59 -59 -59 -59 -59 -59 -59 -59 -59 -59
    phrase 2 * -58 -58 -58 -58 -58 -58 -58 -58 -58 -58 -58
    phrase 2 * -57 -57 -57 -57 -57 -57 -57 -57 -57 -57 -57
    phrase 2 * -56 -56 -56 -56 -56 -56 -56 -56 -56 -56 -56
    phrase 2 * -55 -55 -55 -55 -55 -55 -55 -55 -55 -55 -55
    phrase 2 * -54 -54 -54 -54 -54 -54 -54 -54 -54 -54 -54
    phrase 2 * -53 -53 -53 -53 -53 -53 -53 -53 -53 -53 -53
    phrase 2 * -52 -52 -52 -52 -52 -52 -52 -52 -52 -52 -52
    phrase 2 * -51 -51 -51 -51 -51 -51 -51 -51 -51 -51 -51
    phrase 2 * -50 -50 -50 -50 -50 -50 -50 -50 -50 -50 -50
    phrase 2 * -49 -49 -49 -49 -49 -49 -49 -49 -49 -49 -49
    phrase 2 * -48 -48 -48 -48 -48 -48 -48 -48 -48 -48 -48
    phrase 2 * -47 -47 -47 -47 -47 -47 -47 -47 -47 -47 -47
    phrase 2 * -46 -46 -46 -46 -46 -46 -46 -46 -46 -46 -46
    phrase 2 * -45 -45 -45 -45 -45 -45 -45 -45 -45 -45 -45
    phrase 2 * -44 -44 -44 -44 -44 -44 -44 -44 -44 -44 -44
    phrase 2 * -43 -43 -43 -43 -43 -43 -43 -43 -43 -43 -43
    phrase 2 * -42 -42 -42 -42 -42 -42 -42 -42 -42 -42 -42
    phrase 2 * -41 -41 -41 -41 -41 -41 -41 -41 -41 -41 -41
    phrase 2 * -40 -40 -40 -40 -40 -40 -40 -40 -40 -40 -40
    phrase 2 * -39 -39 -39 -39 -39 -39 -39 -39 -39 -39 -39
    phrase 2 * -38 -38 -38 -38 -38 -38 -38 -38 -38 -38 -38
    phrase 2 * -37 -37 -37 -37 -37 -37 -37 -37 -37 -37 -37
    phrase 2 * -36 -36 -36 -36 -36 -36 -36 -36 -36 -36 -36
    phrase 2 * -35 -35 -35 -35 -35 -35 -35 -35 -35 -35 -35
    phrase 2 * -34 -34 -34 -34 -34 -34 -34 -34 -34 -34 -34
    phrase 2 * -33 -33 -33 -33 -33 -33 -33 -33 -33 -33 -33
    phrase 2 * -32 -32 -32 -32 -32 -32 -32 -32 -32 -32 -32
    phrase 2 * -31 -31 -31 -31 -31 -31 -31 -31 -31 -31 -31
    phrase 2 * -30 -30 -30 -30 -30 -30 -30 -30 -30 -30 -30
    phrase 2 * -29 -29 -29 -29 -29 -29 -29 -29 -29 -29 -29
    phrase 2 * -28 -28 -28 -28 -28 -28 -28 -28 -28 -28 -28
    phrase 2 * -27 -27 -27 -27 -27 -27 -27 -27 -27 -27 -27
    phrase 2 * -26 -26 -26 -26 -26 -26 -26 -26 -26 -26 -26
    phrase 2 * -25 -25 -25 -25 -25 -25 -25 -25 -25 -25 -25
    phrase 2 * -24 -24 -24 -24 -24 -24 -24 -24 -24 -24 -24
    phrase 2 * -23 -23 -23 -23 -23 -23 -23 -23 -23 -23 -23
    phrase 2 * -22 -22 -22 -22 -22 -22 -22 -22 -22 -22 -22
    phrase 2 * -21 -21 -21 -21 -21 -21 -21 -21 -21 -21 -21
    phrase 2 * -20 -20 -20 -20 -20 -20 -20 -20 -20 -20 -20
    phrase 2 * -19 -19 -19 -19 -19 -19 -19 -19 -19 -19 -19
    phrase 2 * -18 -18 -18 -18 -18 -18 -18 -18 -18 -18 -18
    phrase 2 * -17 -17 -17 -17 -17 -17 -17 -17 -17 -17 -17
    phrase 2 * -16 -16 -16 -16 -16 -16 -16 -16 -16 -16 -16
    phrase 2 * -15 -15 -15 -15 -15 -15 -15 -15 -15 -15 -15
    phrase 2 * -14 -14 -14 -14 -14 -14 -14 -14 -14 -14 -14
    phrase 2 * -13 -13 -13 -13 -13 -13 -13 -13 -13 -13 -13
    phrase 2 * -12 -12 -12 -12 -12 -12 -12 -12 -12 -12 -12
    phrase 2 * -11 -11 -11 -11 -11 -11 -11 -11 -11 -11 -11
    phrase 2 * -10 -10 -10 -10 -10 -10 -10 -10 -10 -10 -10
    phrase 2 * -9 -9 -9 -9 -9 -9 -9 -9 -9 -9 -9
    phrase 2 * -8 -8 -8 -8 -8 -8 -8 -8 -8 -8 -8
    phrase 2 * -7 -7 -7 -7 -7 -7 -7 -7 -7 -7 -7
    phrase 2 * -6 -6 -6 -6 -6 -6 -6 -6 -6 -6 -6
    phrase 2 * -5 -5 -5 -5 -5 -5 -5 -5 -5 -5 -5
    phrase 2 * -4 -4 -4 -4 -4 -4 -4 -4 -4 -4 -4
    phrase 2 * -3 -3 -3 -3 -3 -3 -3 -3 -3 -3 -3
    phrase 2 * -2 -2 -2 -2 -2 -2 -2 -2 -2 -2 -2
    phrase 2 * -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1
    phrase 2 * +1 +1 +1 +1 +1 +1 +1 +1 +1 +1 +1
    phrase 2 * +2 +2 +2 +2 +2 +2 +2 +2 +2 +2 +2
    phrase 2 * +3 +3 +3 +3 +3 +3 +3 +3 +3 +3 +3
    phrase 2 * +4 +4 +4 +4 +4 +4 +4 +4 +4 +4 +4
    phrase 2 * +5 +5 +5 +5 +5 +5 +5 +5 +5 +5 +5
    phrase 2 * +6 +6 +6 +6 +6 +6 +6 +6 +6 +6 +6
    phrase 2 * +7 +7 +7 +7 +7 +7 +7 +7 +7 +7 +7
    phrase 2 * +8 +8 +8 +8 +8 +8 +8 +8 +8 +8 +8
    phrase 2 * +9 +9 +9 +9 +9 +9 +9 +9 +9 +9 +9
    phrase 2 * +10 +10 +10 +10 +10 +10 +10 +10 +10 +10 +10
    phrase 2 * +11 +11 +11 +11 +11 +11 +11 +11 +11 +11 +11
    phrase 2 * +12 +12 +12 +12 +12 +12 +12 +12 +12 +12 +12
    phrase 2 * +13 +13 +13 +13 +13 +13 +13 +13 +13 +13 +13
    phrase 2 * +14 +14 +14 +14 +14 +14 +14 +14 +14 +14 +14
    phrase 2 * +15 +15 +15 +15 +15 +15 +15 +15 +15 +15 +15
    phrase 2 * +16 +16 +16 +16 +16 +16 +16 +16 +16 +16 +16
    phrase 2 * +17 +17 +17 +17 +17 +17 +17 +17 +17 +17 +17
    phrase 2 * +18 +18 +18 +18 +18 +18 +18 +18 +18 +18 +18
    phrase 2 * +19 +19 +19 +19 +19 +19 +19 +19 +19 +19 +19
    phrase 2 * +20 +20 +20 +20 +20 +20 +20 +20 +20 +20 +20
    phrase 2 * +21 +21 +21 +21 +21 +21 +21 +21 +21 +21 +21
    phrase 2 * +22 +22 +22 +22 +22 +22 +22 +22 +22 +22 +22
    phrase 2 * +23 +23 +23 +23 +23 +23 +23 +23 +23 +23 +23
    phrase 2 * +24 +24 +24 +24 +24 +24 +24 +24 +24 +24 +24
    phrase 2 * +25 +25 +25 +25 +25 +25 +25 +25 +25 +25 +25
    phrase 2 * +26 +26 +26 +26 +26 +26 +26 +26 +26 +26 +26
    phrase 2 * +27 +27 +27 +27 +27 +27 +27 +27 +27 +27 +27
    phrase 2 * +28 +28 +28 +28 +28 +28 +28 +28 +28 +28 +28
    phrase 2 * +29 +29 +29 +29 +29 +29 +29 +29 +29 +29 +29
    phrase 2 * +30 +30 +30 +30 +30 +30 +30 +30 +30 +30 +30
    phrase 2 * +31 +31 +31 +31 +31 +31 +31 +31 +31 +31 +31
    phrase 2 * +32 +32 +32 +32 +32 +32 +32 +32 +32 +32 +32
    phrase 2 * +33 +33 +33 +33 +33 +33 +33 +33 +33 +33 +33
    phrase 2 * +34 +34 +34 +34 +34 +34 +34 +34 +34 +34 +34
    phrase 2 * +35 +35 +35 +35 +35 +35 +35 +35 +35 +35 +35
    phrase 2 * +36 +36 +36 +36 +36 +36 +36 +36 +36 +36 +36
    phrase 2 * +37 +37 +37 +37 +37 +37 +37 +37 +37 +37 +37
    phrase 2 * +38 +38 +38 +38 +38 +38 +38 +38 +38 +38 +38
    phrase 2 * +39 +39 +39 +39 +39 +39 +39 +39 +39 +39 +39
    phrase 2 * +40 +40 +40 +40 +40 +40 +40 +40 +40 +40 +40
    phrase 2 * +41 +41 +41 +41 +41 +41 +41 +41 +41 +41 +41
    phrase 2 * +42 +42 +42 +42 +42 +42 +42 +42 +42 +42 +42
    phrase 2 * +43 +43 +43 +43 +43 +43 +43 +43 +43 +43 +43
    phrase 2 * +44 +44 +44 +44 +44 +44 +44 +44 +44 +44 +44
    phrase 2 * +45 +45 +45 +45 +45 +45 +45 +45 +45 +45 +45
    phrase 2 * +46 +46 +46 +46 +46 +46 +46 +46 +46 +46 +46
    phrase 2 * +47 +47 +47 +47 +47 +47 +47 +47 +47 +47 +47
    phrase 2 * +48 +48 +48 +48 +48 +48 +48 +48 +48 +48 +48
    phrase 2 * +49 +49 +49 +49 +49 +49 +49 +49 +49 +49 +49
    phrase 2 * +50 +50 +50 +50 +50 +50 +50 +50 +50 +50 +50
    phrase 2 * +51 +51 +51 +51 +51 +51 +51 +51 +51 +51 +51
    phrase 2 * +52 +52 +52 +52 +52 +52 +52 +52 +52 +52 +52
    phrase 2 * +53 +53 +53 +53 +53 +53 +53 +53 +53 +53 +53
    phrase 2 * +54 +54 +54 +54 +54 +54 +54 +54 +54 +54 +54
    phrase 2 * +55 +55 +55 +55 +55 +55 +55 +55 +55 +55 +55
    phrase 2 * +56 +56 +56 +56 +56 +56 +56 +56 +56 +56 +56
    phrase 2 * +57 +57 +57 +57 +57 +57 +57 +57 +57 +57 +57
    phrase 2 * +58 +58 +58 +58 +58 +58 +58 +58 +58 +58 +58
    phrase 2 * +59 +59 +59 +59 +59 +59 +59 +59 +59 +59 +59
    phrase 2 * +60 +60 +60 +60 +60 +60 +60 +60 +60 +60 +60
    phrase 2 * +61 +61 +61 +61 +61 +61 +61 +61 +61 +61 +61
    phrase 2 * +62 +62 +62 +62 +62 +62 +62 +62 +62 +62 +62
    phrase 2 * +63 +63 +63 +63 +63 +63 +63 +63 +63 +63 +63
    phrase 2 * +64 +64 +64 +64 +64 +64 +64 +64 +64 +64 +64
    phrase 2 * +65 +65 +65 +65 +65 +65 +65 +65 +65 +65 +65
    phrase 2 * +66 +66 +66 +66 +66 +66 +66 +66 +66 +66 +66
    phrase 2 * +67 +67 +67 +67 +67 +67 +67 +67 +67 +67 +67
    phrase 2 * +68 +68 +68 +68 +68 +68 +68 +68 +68 +68 +68
    phrase 2 * +69 +69 +69 +69 +69 +69 +69 +69 +69 +69 +69
    phrase 2 * +70 +70 +70 +70 +70 +70 +70 +70 +70 +70 +70
    phrase 2 * +71 +71 +71 +71 +71 +71 +71 +71 +71 +71 +71
    phrase 2 * +72 +72 +72 +72 +72 +72 +72 +72 +72 +72 +72
    phrase 2 * +73 +73 +73 +73 +73 +73 +73 +73 +73 +73 +73
    phrase 2 * +74 +74 +74 +74 +74 +74 +74 +74 +74 +74 +74
    phrase 2 * +75 +75 +75 +75 +75 +75 +75 +75 +75 +75 +75
    phrase 2 * +76 +76 +76 +76 +76 +76 +76 +76 +76 +76 +76
    phrase 2 * +77 +77 +77 +77 +77 +77 +77 +77 +77 +77 +77
    phrase 2 * +78 +78 +78 +78 +78 +78 +78 +78 +78 +78 +78
    phrase 2 * +79 +79 +79 +79 +79 +79 +79 +79 +79 +79 +79
    phrase 2 * +80 +80 +80 +80 +80 +80 +80 +80 +80 +80 +80
    phrase 2 * +81 +81 +81 +81 +81 +81 +81 +81 +81 +81 +81
    phrase 2 * +82 +82 +82 +82 +82 +82 +82 +82 +82 +82 +82
    phrase 2 * +83 +83 +83 +83 +83 +83 +83 +83 +83 +83 +83
    phrase 2 * +84 +84 +84 +84 +84 +84 +84 +84 +84 +84 +84
    phrase 2 * +85 +85 +85 +85 +85 +85 +85 +85 +85 +85 +85
    phrase 2 * +86 +86 +86 +86 +86 +86 +86 +86 +86 +86 +86
    phrase 2 * +87 +87 +87 +87 +87 +87 +87 +87 +87 +87 +87
    phrase 2 * +88 +88 +88 +88 +88 +88 +88 +88 +88 +88 +88
    phrase 2 * +89 +89 +89 +89 +89 +89 +89 +89 +89 +89 +89
    phrase 2 * +90 +90 +90 +90 +90 +90 +90 +90 +90 +90 +90
    phrase 2 * +91 +91 +91 +91 +91 +91 +91 +91 +91 +91 +91
    phrase 2 * +92 +92 +92 +92 +92 +92 +92 +92 +92 +92 +92
    phrase 2 * +93 +93 +93 +93 +93 +93 +93 +93 +93 +93 +93
    phrase 2 * +94 +94 +94 +94 +94 +94 +94 +94 +94 +94 +94
    phrase 2 * +95 +95 +95 +95 +95 +95 +95 +95 +95 +95 +95
    phrase 2 * +96 +96 +96 +96 +96 +96 +96 +96 +96 +96 +96
    phrase 2 * +97 +97 +97 +97 +97 +97 +97 +97 +97 +97 +97
    phrase 2 * +98 +98 +98 +98 +98 +98 +98 +98 +98 +98 +98
    phrase 2 * +99 +99 +99 +99 +99 +99 +99 +99 +99 +99 +99
    phrase 2 * +100 +100 +100 +100 +100 +100 +100 +100 +100 +100 +100
    phrase 2 * +101 +101 +101 +101 +101 +101 +101 +101 +101 +101 +101
    phrase 2 * +102 +102 +102 +102 +102 +102 +102 +102 +102 +102 +102
    phrase 2 * +103 +103 +103 +103 +103 +103 +103 +103 +103 +103 +103
    phrase 2 * +104 +104 +104 +104 +104 +104 +104 +104 +104 +104 +104
    phrase 2 * +105 +105 +105 +105 +105 +105 +105 +105 +105 +105 +105
    phrase 2 * +106 +106 +106 +106 +106 +106 +106 +106 +106 +106 +106
    phrase 2 * +107 +107 +107 +107 +107 +107 +107 +107 +107 +107 +107
    phrase 2 * +108 +108 +108 +108 +108 +108 +108 +108 +108 +108 +108
    phrase 2 * +109 +109 +109 +109 +109 +109 +109 +109 +109 +109 +109
    phrase 2 * +110 +110 +110 +110 +110 +110 +110 +110 +110 +110 +110
    phrase 2 * +111 +111 +111 +111 +111 +111 +111 +111 +111 +111 +111
    phrase 2 * +112 +112 +112 +112 +112 +112 +112 +112 +112 +112 +112
    phrase 2 * +113 +113 +113 +113 +113 +113 +113 +113 +113 +113 +113
    phrase 2 * +114 +114 +114 +114 +114 +114 +114 +114 +114 +114 +114
    phrase 2 * +115 +115 +115 +115 +115 +115 +115 +115 +115 +115 +115
    phrase 2 * +116 +116 +116 +116 +116 +116 +116 +116 +116 +116 +116
    phrase 2 * +117 +117 +117 +117 +117 +117 +117 +117 +117 +117 +117
    phrase 2 * +118 +118 +118 +118 +118 +118 +118 +118 +118 +118 +118
    phrase 2 * +119 +119 +119 +119 +119 +119 +119 +119 +119 +119 +119
    phrase 2 * +120 +120 +120 +120 +120 +120 +120 +120 +120 +120 +120
    phrase 2 * +121 +121 +121 +121 +121 +121 +121 +121 +121 +121 +121
    phrase 2 * +122 +122 +122 +122 +122 +122 +122 +122 +122 +122 +122
    phrase 2 * +123 +123 +123 +123 +123 +123 +123 +123 +123 +123 +123
    phrase 2 * +124 +124 +124 +124 +124 +124 +124 +124 +124 +124 +124
    phrase 2 * +125 +125 +125 +125 +125 +125 +125 +125 +125 +125 +125
    phrase 2 * +126 +126 +126 +126 +126 +126 +126 +126 +126 +126 +126
    phrase 2 * +127 +127 +127 +127 +127 +127 +127 +127 +127 +127 +127
    phrase 2 * +128 +128 +128 +128 +128 +128 +128 +128 +128 +128 +128
    phrase 2 * +129 +129 +129 +129 +129 +129 +129 +129 +129 +129 +129
    phrase 2 * +130 +130 +130 +130 +130 +130 +130 +130 +130 +130 +130
    phrase 2 * +131 +131 +131 +131 +131 +131 +131 +131 +131 +131 +131
    phrase 2 * +132 +132 +132 +132 +132 +132 +132 +132 +132 +132 +132
    phrase 2 * +133 +133 +133 +133 +133 +133 +133 +133 +133 +133 +133
    phrase 2 * +134 +134 +134 +134 +134 +134 +134 +134 +134 +134 +134
    phrase 2 * +135 +135 +135 +135 +135 +135 +135 +135 +135 +135 +135
    phrase 2 * +136 +136 +136 +136 +136 +136 +136 +136 +136 +136 +136
    phrase 2 * +137 +137 +137 +137 +137 +137 +137 +137 +137 +137 +137
    phrase 2 * +138 +138 +138 +138 +138 +138 +138 +138 +138 +138 +138
    phrase 2 * +139 +139 +139 +139 +139 +139 +139 +139 +139 +139 +139
    phrase 2 * +140 +140 +140 +140 +140 +140 +140 +140 +140 +140 +140
    phrase 2 * +141 +141 +141 +141 +141 +141 +141 +141 +141 +141 +141
    phrase 2 * +142 +142 +142 +142 +142 +142 +142 +142 +142 +142 +142
    phrase 2 * +143 +143 +143 +143 +143 +143 +143 +143 +143 +143 +143
    phrase 2 * +144 +144 +144 +144 +144 +144 +144 +144 +144 +144 +144
    phrase 2 * +145 +145 +145 +145 +145 +145 +145 +145 +145 +145 +145
    phrase 2 * +146 +146 +146 +146 +146 +146 +146 +146 +146 +146 +146
    phrase 2 * +147 +147 +147 +147 +147 +147 +147 +147 +147 +147 +147
    phrase 2 * +148 +148 +148 +148 +148 +148 +148 +148 +148 +148 +148
    phrase 2 * +149 +149 +149 +149 +149 +149 +149 +149 +149 +149 +149
    phrase 2 * +150 +150 +150 +150 +150 +150 +150 +150 +150 +150 +150
    phrase 2 * +151 +151 +151 +151 +151 +151 +151 +151 +151 +151 +151
    phrase 2 * +152 +152 +152 +152 +152 +152 +152 +152 +152 +152 +152
    phrase 2 * +153 +153 +153 +153 +153 +153 +153 +153 +153 +153 +153
    phrase 2 * +154 +154 +154 +154 +154 +154 +154 +154 +154 +154 +154
    phrase 2 * +155 +155 +155 +155 +155 +155 +155 +155 +155 +155 +155
    phrase 2 * +156 +156 +156 +156 +156 +156 +156 +156 +156 +156 +156
    phrase 2 * +157 +157 +157 +157 +157 +157 +157 +157 +157 +157 +157
    phrase 2 * +158 +158 +158 +158 +158 +158 +158 +158 +158 +158 +158
    phrase 2 * +159 +159 +159 +159 +159 +159 +159 +159 +159 +159 +159
    phrase 2 * +160 +160 +160 +160 +160 +160 +160 +160 +160 +160 +160
    phrase 2 * +161 +161 +161 +161 +161 +161 +161 +161 +161 +161 +161
    phrase 2 * +162 +162 +162 +162 +162 +162 +162 +162 +162 +162 +162
    phrase 2 * +163 +163 +163 +163 +163 +163 +163 +163 +163 +163 +163
    phrase 2 * +164 +164 +164 +164 +164 +164 +164 +164 +164 +164 +164
    phrase 2 * +165 +165 +165 +165 +165 +165 +165 +165 +165 +165 +165
    phrase 2 * +166 +166 +166 +166 +166 +166 +166 +166 +166 +166 +166
    phrase 2 * +167 +167 +167 +167 +167 +167 +167 +167 +167 +167 +167
    phrase 2 * +168 +168 +168 +168 +168 +168 +168 +168 +168 +168 +168
    phrase 2 * +169 +169 +169 +169 +169 +169 +169 +169 +169 +169 +169
    phrase 2 * +170 +170 +170 +170 +170 +170 +170 +170 +170 +170 +170
    phrase 2 * +171 +171 +171 +171 +171 +171 +171 +171 +171 +171 +171
    phrase 2 * +172 +172 +172 +172 +172 +172 +172 +172 +172 +172 +172
    phrase 2 * +173 +173 +173 +173 +173 +173 +173 +173 +173 +173 +173
    phrase 2 * +174 +174 +174 +174 +174 +174 +174 +174 +174 +174 +174
    phrase 2 * +175 +175 +175 +175 +175 +175 +175 +175 +175 +175 +175
    phrase 2 * +176 +176 +176 +176 +176 +176 +176 +176 +176 +176 +176
    phrase 2 * +177 +177 +177 +177 +177 +177 +177 +177 +177 +177 +177
    phrase 2 * +178 +178 +178 +178 +178 +178 +178 +178 +178 +178 +178
    phrase 2 * +179 +179 +179 +179 +179 +179 +179 +179 +179 +179 +179
    phrase 2 * +180 +180 +180 +180 +180 +180 +180 +180 +180 +180 +180
    phrase 2 * +181 +181 +181 +181 +181 +181 +181 +181 +181 +181 +181
    phrase 2 * +182 +182 +182 +182 +182 +182 +182 +182 +182 +182 +182
    phrase 2 * +183 +183 +183 +183 +183 +183 +183 +183 +183 +183 +183
    phrase 2 * +184 +184 +184 +184 +184 +184 +184 +184 +184 +184 +184
    phrase 2 * +185 +185 +185 +185 +185 +185 +185 +185 +185 +185 +185
    phrase 2 * +186 +186 +186 +186 +186 +186 +186 +186 +186 +186 +186
    phrase 2 * +187 +187 +187 +187 +187 +187 +187 +187 +187 +187 +187
    phrase 2 * +188 +188 +188 +188 +188 +188 +188 +188 +188 +188 +188
    phrase 2 * +189 +189 +189 +189 +189 +189 +189 +189 +189 +189 +189
    phrase 2 * +190 +190 +190 +190 +190 +190 +190 +190 +190 +190 +190
    phrase 2 * +191 +191 +191 +191 +191 +191 +191 +191 +191 +191 +191
    phrase 2 * +192 +192 +192 +192 +192 +192 +192 +192 +192 +192 +192
    phrase 2 * +193 +193 +193 +193 +193 +193 +193 +193 +193 +193 +193
    phrase 2 * +194 +194 +194 +194 +194 +194 +194 +194 +194 +194 +194
    phrase 2 * +195 +195 +195 +195 +195 +195 +195 +195 +195 +195 +195
    phrase 2 * +196 +196 +196 +196 +196 +196 +196 +196 +196 +196 +196
    phrase 2 * +197 +197 +197 +197 +197 +197 +197 +197 +197 +197 +197
    phrase 2 * +198 +198 +198 +198 +198 +198 +198 +198 +198 +198 +198
    phrase 2 * +199 +199 +199 +199 +199 +199 +199 +199 +199 +199 +199
    phrase 2 * +200 +200 +200 +200 +200 +200 +200 +200 +200 +200 +200
    phrase 2 * +201 +201 +201 +201 +201 +201 +201 +201 +201 +201 +201
    phrase 2 * +202 +202 +202 +202 +202 +202 +202 +202 +202 +202 +202
    phrase 2 * +203 +203 +203 +203 +203 +203 +203 +203 +203 +203 +203
    phrase 2 * +204 +204 +204 +204 +204 +204 +204 +204 +204 +204 +204
    phrase 2 * +205 +205 +205 +205 +205 +205 +205 +205 +205 +205 +205
    phrase 2 * +206 +206 +206 +206 +206 +206 +206 +206 +206 +206 +206
    phrase 2 * +207 +207 +207 +207 +207 +207 +207 +207 +207 +207 +207
    phrase 2 * +208 +208 +208 +208 +208 +208 +208 +208 +208 +208 +208
    phrase 2 * +209 +209 +209 +209 +209 +209 +209 +209 +209 +209 +209
    phrase 2 * +210 +210 +210 +210 +210 +210 +210 +210 +210 +210 +210
    phrase 2 * +211 +211 +211 +211 +211 +211 +211 +211 +211 +211 +211
    phrase 2 * +212 +212 +212 +212 +212 +212 +212 +212 +212 +212 +212
    phrase 2 * +213 +213 +213 +213 +213 +213 +213 +213 +213 +213 +213
    phrase 2 * +214 +214 +214 +214 +214 +214 +214 +214 +214 +214 +214
    phrase 2 * +215 +215 +215 +215 +215 +215 +215 +215 +215 +215 +215
    phrase 2 * +216 +216 +216 +216 +216 +216 +216 +216 +216 +216 +216
    phrase 2 * +217 +217 +217 +217 +217 +217 +217 +217 +217 +217 +217
    phrase 2 * +218 +218 +218 +218 +218 +218 +218 +218 +218 +218 +218
    phrase 2 * +219 +219 +219 +219 +219 +219 +219 +219 +219 +219 +219
    phrase 2 * +220 +220 +220 +220 +220 +220 +220 +220 +220 +220 +220
    phrase 2 * +221 +221 +221 +221 +221 +221 +221 +221 +221 +221 +221
    phrase 2 * +222 +222 +222 +222 +222 +222 +222 +222 +222 +222 +222
    phrase 2 * +223 +223 +223 +223 +223 +223 +223 +223 +223 +223 +223
    phrase 2 * +224 +224 +224 +224 +224 +224 +224 +224 +224 +224 +224
    phrase 2 * +225 +225 +225 +225 +225 +225 +225 +225 +225 +225 +225
    phrase 2 * +226 +226 +226 +226 +226 +226 +226 +226 +226 +226 +226
    phrase 2 * +227 +227 +227 +227 +227 +227 +227 +227 +227 +227 +227
    phrase 2 * +228 +228 +228 +228 +228 +228 +228 +228 +228 +228 +228
    phrase 2 * +229 +229 +229 +229 +229 +229 +229 +229 +229 +229 +229
    phrase 2 * +230 +230 +230 +230 +230 +230 +230 +230 +230 +230 +230
    phrase 2 * +231 +231 +231 +231 +231 +231 +231 +231 +231 +231 +231
    phrase 2 * +232 +232 +232 +232 +232 +232 +232 +232 +232 +232 +232
    phrase 2 * +233 +233 +233 +233 +233 +233 +233 +233 +233 +233 +233
    phrase 2 * +234 +234 +234 +234 +234 +234 +234 +234 +234 +234 +234
    phrase 2 * +235 +235 +235 +235 +235 +235 +235 +235 +235 +235 +235
    phrase 2 * +236 +236 +236 +236 +236 +236 +236 +236 +236 +236 +236
    phrase 2 * +237 +237 +237 +237 +237 +237 +237 +237 +237 +237 +237
    phrase 2 * +238 +238 +238 +238 +238 +238 +238 +238 +238 +238 +238
    phrase 2 * +239 +239 +239 +239 +239 +239 +239 +239 +239 +239 +239
    phrase 2 * +240 +240 +240 +240 +240 +240 +240 +240 +240 +240 +240
    phrase 2 * +241 +241 +241 +241 +241 +241 +241 +241 +241 +241 +241
    phrase 2 * +242 +242 +242 +242 +242 +242 +242 +242 +242 +242 +242
    phrase 2 * +243 +243 +243 +243 +243 +243 +243 +243 +243 +243 +243
    phrase 2 * +244 +244 +244 +244 +244 +244 +244 +244 +244 +244 +244
    phrase 2 * +245 +245 +245 +245 +245 +245 +245 +245 +245 +245 +245
    phrase 2 * +246 +246 +246 +246 +246 +246 +246 +246 +246 +246 +246
    phrase 2 * +247 +247 +247 +247 +247 +247 +247 +247 +247 +247 +247
    phrase 2 * +248 +248 +248 +248 +248 +248 +248 +248 +248 +248 +248
    phrase 2 * +249 +249 +249 +249 +249 +249 +249 +249 +249 +249 +249
    phrase 2 * +250 +250 +250 +250 +250 +250 +250 +250 +250 +250 +250
    phrase 2 * +251 +251 +251 +251 +251 +251 +251 +251 +251 +251 +251
    phrase 2 * +252 +252 +252 +252 +252 +252 +252 +252 +252 +252 +252
    phrase 2 * +253 +253 +253 +253 +253 +253 +253 +253 +253 +253 +253
    phrase 2 * +254 +254 +254 +254 +254 +254 +254 +254 +254 +254 +254
    phrase 2 * +255 +255 +255 +255 +255 +255 +255 +255 +255 +255 +255
    phrase 2 * +256 +256 +256 +256 +256 +256 +256 +256 +256 +256 +256
    phrase 2 * +257 +257 +257 +257 +257 +257 +257 +257 +257 +257 +257
    phrase 2 * +258 +258 +258 +258 +258 +258 +258 +258 +258 +258 +258
    phrase 2 * +259 +259 +259 +259 +259 +259 +259 +259 +259 +259 +259
    phrase 2 * +260 +260 +260 +260 +260 +260 +260 +260 +260 +260 +260
    phrase 2 * +261 +261 +261 +261 +261 +261 +261 +261 +261 +261 +261
    phrase 2 * +262 +262 +262 +262 +262 +262 +262 +262 +262 +262 +262
    phrase 2 * +263 +263 +263 +263 +263 +263 +263 +263 +263 +263 +263
    phrase 2 * +264 +264 +264 +264 +264 +264 +264 +264 +264 +264 +264
    phrase 2 * +265 +265 +265 +265 +265 +265 +265 +265 +265 +265 +265
    phrase 2 * +266 +266 +266 +266 +266 +266 +266 +266 +266 +266 +266
    phrase 2 * +267 +267 +267 +267 +267 +267 +267 +267 +267 +267 +267
    phrase 2 * +268 +268 +268 +268 +268 +268 +268 +268 +268 +268 +268
    phrase 2 * +269 +269 +269 +269 +269 +269 +269 +269 +269 +269 +269
    phrase 2 * +270 +270 +270 +270 +270 +270 +270 +270 +270 +270 +270
    phrase 2 * +271 +271 +271 +271 +271 +271 +271 +271 +271 +271 +271
    phrase 2 * +272 +272 +272 +272 +272 +272 +272 +272 +272 +272 +272
    phrase 2 * +273 +273 +273 +273 +273 +273 +273 +273 +273 +273 +273
    phrase 2 * +274 +274 +274 +274 +274 +274 +274 +274 +274 +274 +274
    phrase 2 * +275 +275 +275 +275 +275 +275 +275 +275 +275 +275 +275
    phrase 2 * +276 +276 +276 +276 +276 +276 +276 +276 +276 +276 +276
    phrase 2 * +277 +277 +277 +277 +277 +277 +277 +277 +277 +277 +277
    phrase 2 * +278 +278 +278 +278 +278 +278 +278 +278 +278 +278 +278
    phrase 2 * +279 +279 +279 +279 +279 +279 +279 +279 +279 +279 +279
    phrase 2 * +280 +280 +280 +280 +280 +280 +280 +280 +280 +280 +280
    phrase 2 * +281 +281 +281 +281 +281 +281 +281 +281 +281 +281 +281
    phrase 2 * +282 +282 +282 +282 +282 +282 +282 +282 +282 +282 +282
    phrase 2 * +283 +283 +283 +283 +283 +283 +283 +283 +283 +283 +283
    phrase 2 * +284 +284 +284 +284 +284 +284 +284 +284 +284 +284 +284
    phrase 2 * +285 +285 +285 +285 +285 +285 +285 +285 +285 +285 +285
    phrase 2 * +286 +286 +286 +286 +286 +286 +286 +286 +286 +286 +286
    phrase 2 * +287 +287 +287 +287 +287 +287 +287 +287 +287 +287 +287
    phrase 2 * +288 +288 +288 +288 +288 +288 +288 +288 +288 +288 +288
    phrase 2 * +289 +289 +289 +289 +289 +289 +289 +289 +289 +289 +289
    phrase 2 * +290 +290 +290 +290 +290 +290 +290 +290 +290 +290 +290
    phrase 2 * +291 +291 +291 +291 +291 +291 +291 +291 +291 +291 +291
    phrase 2 * +292 +292 +292 +292 +292 +292 +292 +292 +292 +292 +292
    phrase 2 * +293 +293 +293 +293 +293 +293 +293 +293 +293 +293 +293
    phrase 2 * +294 +294 +294 +294 +294 +294 +294 +294 +294 +294 +294
    phrase 2 * +295 +295 +295 +295 +295 +295 +295 +295 +295 +295 +295
    phrase 2 * +296 +296 +296 +296 +296 +296 +296 +296 +296 +296 +296
    phrase 2 * +297 +297 +297 +297 +297 +297 +297 +297 +297 +297 +297
    phrase 2 * +298 +298 +298 +298 +298 +298 +298 +298 +298 +298 +298
    phrase 2 * +299 +299 +299 +299 +299 +299 +299 +299 +299 +299 +299
    phrase 2 * +300 +300 +300 +300 +300 +300 +300 +300 +300 +300 +300
    phrase 2 * +301 +301 +301 +301 +301 +301 +301 +301 +301 +301 +301
    phrase 2 * +302 +302 +302 +302 +302 +302 +302 +302 +302 +302 +302
    phrase 2 * +303 +303 +303 +303 +303 +303 +303 +303 +303 +303 +303
    phrase 2 * +304 +304 +304 +304 +304 +304 +304 +304 +304 +304 +304
    phrase 2 * +305 +305 +305 +305 +305 +305 +305 +305 +305 +305 +305
    phrase 2 * +306 +306 +306 +306 +306 +306 +306 +306 +306 +306 +306
    phrase 2 * +307 +307 +307 +307 +307 +307 +307 +307 +307 +307 +307
    phrase 2 * +308 +308 +308 +308 +308 +308 +308 +308 +308 +308 +308
    phrase 2 * +309 +309 +309 +309 +309 +309 +309 +309 +309 +309 +309
    phrase 2 * +310 +310 +310 +310 +310 +310 +310 +310 +310 +310 +310
    phrase 2 * +311 +311 +311 +311 +311 +311 +311 +311 +311 +311 +311
    phrase 2 * +312 +312 +312 +312 +312 +312 +312 +312 +312 +312 +312
    phrase 2 * +313 +313 +313 +313 +313 +313 +313 +313 +313 +313 +313
    phrase 2 * +314 +314 +314 +314 +314 +314 +314 +314 +314 +314 +314
    phrase 2 * +315 +315 +315 +315 +315 +315 +315 +315 +315 +315 +315
    phrase 2 * +316 +316 +316 +316 +316 +316 +316 +316 +316 +316 +316
    phrase 2 * +317 +317 +317 +317 +317 +317 +317 +317 +317 +317 +317
    phrase 2 * +318 +318 +318 +318 +318 +318 +318 +318 +318 +318 +318
    phrase 2 * +319 +319 +319 +319 +319 +319 +319 +319 +319 +319 +319
    phrase 2 * +320 +320 +320 +320 +320 +320 +320 +320 +320 +320 +320
    phrase 2 * +321 +321 +321 +321 +321 +321 +321 +321 +321 +321 +321
    phrase 2 * +322 +322 +322 +322 +322 +322 +322 +322 +322 +322 +322
    phrase 2 * +323 +323 +323 +323 +323 +323 +323 +323 +323 +323 +323
    phrase 2 * +324 +324 +324 +324 +324 +324 +324 +324 +324 +324 +324
    phrase 2 * +325 +325 +325 +325 +325 +325 +325 +325 +325 +325 +325
    phrase 2 * +326 +326 +326 +326 +326 +326 +326 +326 +326 +326 +326
    phrase 2 * +327 +327 +327 +327 +327 +327 +327 +327 +327 +327 +327
    phrase 2 * +328 +328 +328 +328 +328 +328 +328 +328 +328 +328 +328
    phrase 2 * +329 +329 +329 +329 +329 +329 +329 +329 +329 +329 +329
    phrase 2 * +330 +330 +330 +330 +330 +330 +330 +330 +330 +330 +330
    phrase 2 * +331 +331 +331 +331 +331 +331 +331 +331 +331 +331 +331
    phrase 2 * +332 +332 +332 +332 +332 +332 +332 +332 +332 +332 +332
    phrase 2 * +333 +333 +333 +333 +333 +333 +333 +333 +333 +333 +333
    phrase 2 * +334 +334 +334 +334 +334 +334 +334 +334 +334 +334 +334
    phrase 2 * +335 +335 +335 +335 +335 +335 +335 +335 +335 +335 +335
    phrase 2 * +336 +336 +336 +336 +336 +336 +336 +336 +336 +336 +336
    phrase 2 * +337 +337 +337 +337 +337 +337 +337 +337 +337 +337 +337
    phrase 2 * +338 +338 +338 +338 +338 +338 +338 +338 +338 +338 +338
    phrase 2 * +339 +339 +339 +339 +339 +339 +339 +339 +339 +339 +339
    phrase 2 * +340 +340 +340 +340 +340 +340 +340 +340 +340 +340 +340
    phrase 2 * +341 +341 +341 +341 +341 +341 +341 +341 +341 +341 +341
    phrase 2 * +342 +342 +342 +342 +342 +342 +342 +342 +342 +342 +342
    phrase 2 * +343 +343 +343 +343 +343 +343 +343 +343 +343 +343 +343
    phrase 2 * +344 +344 +344 +344 +344 +344 +344 +344 +344 +344 +344
    phrase 2 * +345 +345 +345 +345 +345 +345 +345 +345 +345 +345 +345
    phrase 2 * +346 +346 +346 +346 +346 +346 +346 +346 +346 +346 +346
    phrase 2 * +347 +347 +347 +347 +347 +347 +347 +347 +347 +347 +347
    phrase 2 * +348 +348 +348 +348 +348 +348 +348 +348 +348 +348 +348
    phrase 2 * +349 +349 +349 +349 +349 +349 +349 +349 +349 +349 +349
    phrase 2 * +350 +350 +350 +350 +350 +350 +350 +350 +350 +350 +350
    phrase 2 * +351 +351 +351 +351 +351 +351 +351 +351 +351 +351 +351
    phrase 2 * +352 +352 +352 +352 +352 +352 +352 +352 +352 +352 +352
    phrase 2 * +353 +353 +353 +353 +353 +353 +353 +353 +353 +353 +353
    phrase 2 * +354 +354 +354 +354 +354 +354 +354 +354 +354 +354 +354
    phrase 2 * +355 +355 +355 +355 +355 +355 +355 +355 +355 +355 +355
    phrase 2 * +356 +356 +356 +356 +356 +356 +356 +356 +356 +356 +356
    phrase 2 * +357 +357 +357 +357 +357 +357 +357 +357 +357 +357 +357
    phrase 2 * +358 +358 +358 +358 +358 +358 +358 +358 +358 +358 +358
    phrase 2 * +359 +359 +359 +359 +359 +359 +359 +359 +359 +359 +359
    phrase 2 * +360 +360 +360 +360 +360 +360 +360 +360 +360 +360 +360
    phrase 2 * +361 +361 +361 +361 +361 +361 +361 +361 +361 +361 +361
    phrase 2 * +362 +362 +362 +362 +362 +362 +362 +362 +362 +362 +362
    phrase 2 * +363 +363 +363 +363 +363 +363 +363 +363 +363 +363 +363
    phrase 2 * +364 +364 +364 +364 +364 +364 +364 +364 +364 +364 +364
    phrase 2 * +365 +365 +365 +365 +365 +365 +365 +365 +365 +365 +365
    phrase 2 * +366 +366 +366 +366 +366 +366 +366 +366 +366 +366 +366
    phrase 2 * +367 +367 +367 +367 +367 +367 +367 +367 +367 +367 +367
    phrase 2 * +368 +368 +368 +368 +368 +368 +368 +368 +368 +368 +368
    phrase 2 * +369 +369 +369 +369 +369 +369 +369 +369 +369 +369 +369
    phrase 2 * +370 +370 +370 +370 +370 +370 +370 +370 +370 +370 +370
    phrase 2 * +371 +371 +371 +371 +371 +371 +371 +371 +371 +371 +371
    phrase 2 * +372 +372 +372 +372 +372 +372 +372 +372 +372 +372 +372
    phrase 2 * +373 +373 +373 +373 +373 +373 +373 +373 +373 +373 +373
    phrase 2 * +374 +374 +374 +374 +374 +374 +374 +374 +374 +374 +374
    phrase 2 * +375 +375 +375 +375 +375 +375 +375 +375 +375 +375 +375
    phrase 2 * +376 +376 +376 +376 +376 +376 +376 +376 +376 +376 +376
    phrase 2 * +377 +377 +377 +377 +377 +377 +377 +377 +377 +377 +377
    phrase 2 * +378 +378 +378 +378 +378 +378 +378 +378 +378 +378 +378
    phrase 2 * +379 +379 +379 +379 +379 +379 +379 +379 +379 +379 +379
    phrase 2 * +380 +380 +380 +380 +380 +380 +380 +380 +380 +380 +380
    phrase 2 * +381 +381 +381 +381 +381 +381 +381 +381 +381 +381 +381
    phrase 2 * +382 +382 +382 +382 +382 +382 +382 +382 +382 +382 +382
    phrase 2 * +383 +383 +383 +383 +383 +383 +383 +383 +383 +383 +383
    phrase 2 * +384 +384 +384 +384 +384 +384 +384 +384 +384 +384 +384
    phrase 2 * +385 +385 +385 +385 +385 +385 +385 +385 +385 +385 +385
    phrase 2 * +386 +386 +386 +386 +386 +386 +386 +386 +386 +386 +386
    phrase 2 * +387 +387 +387 +387 +387 +387 +387 +387 +387 +387 +387
    phrase 2 * +388 +388 +388 +388 +388 +388 +388 +388 +388 +388 +388
    phrase 2 * +389 +389 +389 +389 +389 +389 +389 +389 +389 +389 +389
    phrase 2 * +390 +390 +390 +390 +390 +390 +390 +390 +390 +390 +390
    phrase 2 * +391 +391 +391 +391 +391 +391 +391 +391 +391 +391 +391
    phrase 2 * +392 +392 +392 +392 +392 +392 +392 +392 +392 +392 +392
    phrase 2 * +393 +393 +393 +393 +393 +393 +393 +393 +393 +393 +393
    phrase 2 * +394 +394 +394 +394 +394 +394 +394 +394 +394 +394 +394
    phrase 2 * +395 +395 +395 +395 +395 +395 +395 +395 +395 +395 +395
    phrase 2 * +396 +396 +396 +396 +396 +396 +396 +396 +396 +396 +396
    phrase 2 * +397 +397 +397 +397 +397 +397 +397 +397 +397 +397 +397
    phrase 2 * +398 +398 +398 +398 +398 +398 +398 +398 +398 +398 +398
    phrase 2 * +399 +399 +399 +399 +399 +399 +399 +399 +399 +399 +399
    phrase 2 * +400 +400 +400 +400 +400 +400 +400 +400 +400 +400 +400
    phrase 2 * +401 +401 +401 +401 +401 +401 +401 +401 +401 +401 +401
    phrase 2 * +402 +402 +402 +402 +402 +402 +402 +402 +402 +402 +402
    phrase 2 * +403 +403 +403 +403 +403 +403 +403 +403 +403 +403 +403
    phrase 2 * +404 +404 +404 +404 +404 +404 +404 +404 +404 +404 +404
    phrase 2 * +405 +405 +405 +405 +405 +405 +405 +405 +405 +405 +405
    phrase 2 * +406 +406 +406 +406 +406 +406 +406 +406 +406 +406 +406
    phrase 2 * +407 +407 +407 +407 +407 +407 +407 +407 +407 +407 +407
    phrase 2 * +408 +408 +408 +408 +408 +408 +408 +408 +408 +408 +408
    phrase 2 * +409 +409 +409 +409 +409 +409 +409 +409 +409 +409 +409
    phrase 2 * +410 +410 +410 +410 +410 +410 +410 +410 +410 +410 +410
    phrase 2 * +411 +411 +411 +411 +411 +411 +411 +411 +411 +411 +411
    phrase 2 * +412 +412 +412 +412 +412 +412 +412 +412 +412 +412 +412
    phrase 2 * +413 +413 +413 +413 +413 +413 +413 +413 +413 +413 +413
    phrase 2 * +414 +414 +414 +414 +414 +414 +414 +414 +414 +414 +414
    phrase 2 * +415 +415 +415 +415 +415 +415 +415 +415 +415 +415 +415
    phrase 2 * +416 +416 +416 +416 +416 +416 +416 +416 +416 +416 +416
    phrase 2 * +417 +417 +417 +417 +417 +417 +417 +417 +417 +417 +417
    phrase 2 * +418 +418 +418 +418 +418 +418 +418 +418 +418 +418 +418
    phrase 2 * +419 +419 +419 +419 +419 +419 +419 +419 +419 +419 +419
    phrase 2 * +420 +420 +420 +420 +420 +420 +420 +420 +420 +420 +420
    phrase 2 * +421 +421 +421 +421 +421 +421 +421 +421 +421 +421 +421
    phrase 2 * +422 +422 +422 +422 +422 +422 +422 +422 +422 +422 +422
    phrase 2 * +423 +423 +423 +423 +423 +423 +423 +423 +423 +423 +423
    phrase 2 * +424 +424 +424 +424 +424 +424 +424 +424 +424 +424 +424
    phrase 2 * +425 +425 +425 +425 +425 +425 +425 +425 +425 +425 +425
    phrase 2 * +426 +426 +426 +426 +426 +426 +426 +426 +426 +426 +426
    phrase 2 * +427 +427 +427 +427 +427 +427 +427 +427 +427 +427 +427
    phrase 2 * +428 +428 +428 +428 +428 +428 +428 +428 +428 +428 +428
    phrase 2 * +429 +429 +429 +429 +429 +429 +429 +429 +429 +429 +429
    phrase 2 * +430 +430 +430 +430 +430 +430 +430 +430 +430 +430 +430
    phrase 2 * +431 +431 +431 +431 +431 +431 +431 +431 +431 +431 +431
    phrase 2 * +432 +432 +432 +432 +432 +432 +432 +432 +432 +432 +432
    phrase 2 * +433 +433 +433 +433 +433 +433 +433 +433 +433 +433 +433
    phrase 2 * +434 +434 +434 +434 +434 +434 +434 +434 +434 +434 +434
    phrase 2 * +435 +435 +435 +435 +435 +435 +435 +435 +435 +435 +435
    phrase 2 * +436 +436 +436 +436 +436 +436 +436 +436 +436 +436 +436
    phrase 2 * +437 +437 +437 +437 +437 +437 +437 +437 +437 +437 +437
    phrase 2 * +438 +438 +438 +438 +438 +438 +438 +438 +438 +438 +438
    phrase 2 * +439 +439 +439 +439 +439 +439 +439 +439 +439 +439 +439
    phrase 2 * +440 +440 +440 +440 +440 +440 +440 +440 +440 +440 +440
    phrase 2 * +441 +441 +441 +441 +441 +441 +441 +441 +441 +441 +441
    phrase 2 * +442 +442 +442 +442 +442 +442 +442 +442 +442 +442 +442
    phrase 2 * +443 +443 +443 +443 +443 +443 +443 +443 +443 +443 +443
    phrase 2 * +444 +444 +444 +444 +444 +444 +444 +444 +444 +444 +444
    phrase 2 * +445 +445 +445 +445 +445 +445 +445 +445 +445 +445 +445
    phrase 2 * +446 +446 +446 +446 +446 +446 +446 +446 +446 +446 +446
    phrase 2 * +447 +447 +447 +447 +447 +447 +447 +447 +447 +447 +447
    phrase 2 * +448 +448 +448 +448 +448 +448 +448 +448 +448 +448 +448
    phrase 2 * +449 +449 +449 +449 +449 +449 +449 +449 +449 +449 +449
    phrase 2 * +450 +450 +450 +450 +450 +450 +450 +450 +450 +450 +450
    phrase 2 * +451 +451 +451 +451 +451 +451 +451 +451 +451 +451 +451
    phrase 2 * +452 +452 +452 +452 +452 +452 +452 +452 +452 +452 +452
    phrase 2 * +453 +453 +453 +453 +453 +453 +453 +453 +453 +453 +453
    phrase 2 * +454 +454 +454 +454 +454 +454 +454 +454 +454 +454 +454
    phrase 2 * +455 +455 +455 +455 +455 +455 +455 +455 +455 +455 +455
    phrase 2 * +456 +456 +456 +456 +456 +456 +456 +456 +456 +456 +456
    phrase 2 * +457 +457 +457 +457 +457 +457 +457 +457 +457 +457 +457
    phrase 2 * +458 +458 +458 +458 +458 +458 +458 +458 +458 +458 +458
    phrase 2 * +459 +459 +459 +459 +459 +459 +459 +459 +459 +459 +459
    phrase 2 * +460 +460 +460 +460 +460 +460 +460 +460 +460 +460 +460
    phrase 2 * +461 +461 +461 +461 +461 +461 +461 +461 +461 +461 +461
    phrase 2 * +462 +462 +462 +462 +462 +462 +462 +462 +462 +462 +462
    phrase 2 * +463 +463 +463 +463 +463 +463 +463 +463 +463 +463 +463
    phrase 2 * +464 +464 +464 +464 +464 +464 +464 +464 +464 +464 +464
    phrase 2 * +465 +465 +465 +465 +465 +465 +465 +465 +465 +465 +465
    phrase 2 * +466 +466 +466 +466 +466 +466 +466 +466 +466 +466 +466
    phrase 2 * +467 +467 +467 +467 +467 +467 +467 +467 +467 +467 +467
    phrase 2 * +468 +468 +468 +468 +468 +468 +468 +468 +468 +468 +468
    phrase 2 * +469 +469 +469 +469 +469 +469 +469 +469 +469 +469 +469
    phrase 2 * +470 +470 +470 +470 +470 +470 +470 +470 +470 +470 +470
    phrase 2 * +471 +471 +471 +471 +471 +471 +471 +471 +471 +471 +471
    phrase 2 * +472 +472 +472 +472 +472 +472 +472 +472 +472 +472 +472
    phrase 2 * +473 +473 +473 +473 +473 +473 +473 +473 +473 +473 +473
    phrase 2 * +474 +474 +474 +474 +474 +474 +474 +474 +474 +474 +474
    phrase 2 * +475 +475 +475 +475 +475 +475 +475 +475 +475 +475 +475
    phrase 2 * +476 +476 +476 +476 +476 +476 +476 +476 +476 +476 +476
    phrase 2 * +477 +477 +477 +477 +477 +477 +477 +477 +477 +477 +477
    phrase 2 * +478 +478 +478 +478 +478 +478 +478 +478 +478 +478 +478
    phrase 2 * +479 +479 +479 +479 +479 +479 +479 +479 +479 +479 +479
    phrase 2 * +480 +480 +480 +480 +480 +480 +480 +480 +480 +480 +480
    phrase 2 * +481 +481 +481 +481 +481 +481 +481 +481 +481 +481 +481
    phrase 2 * +482 +482 +482 +482 +482 +482 +482 +482 +482 +482 +482
    phrase 2 * +483 +483 +483 +483 +483 +483 +483 +483 +483 +483 +483
    phrase 2 * +484 +484 +484 +484 +484 +484 +484 +484 +484 +484 +484
    phrase 2 * +485 +485 +485 +485 +485 +485 +485 +485 +485 +485 +485
    phrase 2 * +486 +486 +486 +486 +486 +486 +486 +486 +486 +486 +486
    phrase 2 * +487 +487 +487 +487 +487 +487 +487 +487 +487 +487 +487
    phrase 2 * +488 +488 +488 +488 +488 +488 +488 +488 +488 +488 +488
    phrase 2 * +489 +489 +489 +489 +489 +489 +489 +489 +489 +489 +489
    phrase 2 * +490 +490 +490 +490 +490 +490 +490 +490 +490 +490 +490
    phrase 2 * +491 +491 +491 +491 +491 +491 +491 +491 +491 +491 +491
    phrase 2 * +492 +492 +492 +492 +492 +492 +492 +492 +492 +492 +492
    phrase 2 * +493 +493 +493 +493 +493 +493 +493 +493 +493 +493 +493
    phrase 2 * +494 +494 +494 +494 +494 +494 +494 +494 +494 +494 +494
    phrase 2 * +495 +495 +495 +495 +495 +495 +495 +495 +495 +495 +495
    phrase 2 * +496 +496 +496 +496 +496 +496 +496 +496 +496 +496 +496
    phrase 2 * +497 +497 +497 +497 +497 +497 +497 +497 +497 +497 +497
    phrase 2 * +498 +498 +498 +498 +498 +498 +498 +498 +498 +498 +498
    phrase 2 * +499 +499 +499 +499 +499 +499 +499 +499 +499 +499 +499
    phrase 2 * +500 +500 +500 +500 +500 +500 +500 +500 +500 +500 +500
    phrase 2 * +501 +501 +501 +501 +501 +501 +501 +501 +501 +501 +501
    phrase 2 * +502 +502 +502 +502 +502 +502 +502 +502 +502 +502 +502
    phrase 2 * +503 +503 +503 +503 +503 +503 +503 +503 +503 +503 +503
    phrase 2 * +504 +504 +504 +504 +504 +504 +504 +504 +504 +504 +504
    phrase 2 * +505 +505 +505 +505 +505 +505 +505 +505 +505 +505 +505
    phrase 2 * +506 +506 +506 +506 +506 +506 +506 +506 +506 +506 +506
    phrase 2 * +507 +507 +507 +507 +507 +507 +507 +507 +507 +507 +507
    phrase 2 * +508 +508 +508 +508 +508 +508 +508 +508 +508 +508 +508
    phrase 2 * +509 +509 +509 +509 +509 +509 +509 +509 +509 +509 +509
    phrase 2 * +510 +510 +510 +510 +510 +510 +510 +510 +510 +510 +510
    phrase 2 * +511 +511 +511 +511 +511 +511 +511 +511 +511 +511 +511
    phrase 2 * +512 +512 +512 +512 +512 +512 +512 +512 +512 +512 +512
    phrase 2 * +513 +513 +513 +513 +513 +513 +513 +513 +513 +513 +513
    phrase 2 * +514 +514 +514 +514 +514 +514 +514 +514 +514 +514 +514
    phrase 2 * +515 +515 +515 +515 +515 +515 +515 +515 +515 +515 +515
    phrase 2 * +516 +516 +516 +516 +516 +516 +516 +516 +516 +516 +516
    phrase 2 * +517 +517 +517 +517 +517 +517 +517 +517 +517 +517 +517
    phrase 2 * +518 +518 +518 +518 +518 +518 +518 +518 +518 +518 +518
    phrase 2 * +519 +519 +519 +519 +519 +519 +519 +519 +519 +519 +519
    phrase 2 * +520 +520 +520 +520 +520 +520 +520 +520 +520 +520 +520
    phrase 2 * +521 +521 +521 +521 +521 +521 +521 +521 +521 +521 +521
    phrase 2 * +522 +522 +522 +522 +522 +522 +522 +522 +522 +522 +522
    phrase 2 * +523 +523 +523 +523 +523 +523 +523 +523 +523 +523 +523
    phrase 2 * +524 +524 +524 +524 +524 +524 +524 +524 +524 +524 +524
    phrase 2 * +525 +525 +525 +525 +525 +525 +525 +525 +525 +525 +525
    phrase 2 * +526 +526 +526 +526 +526 +526 +526 +526 +526 +526 +526
    phrase 2 * +527 +527 +527 +527 +527 +527 +527 +527 +527 +527 +527
    phrase 2 * +528 +528 +528 +528 +528 +528 +528 +528 +528 +528 +528
    phrase 2 * +529 +529 +529 +529 +529 +529 +529 +529 +529 +529 +529
    phrase 2 * +530 +530 +530 +530 +530 +530 +530 +530 +530 +530 +530
    phrase 2 * +531 +531 +531 +531 +531 +531 +531 +531 +531 +531 +531
    phrase 2 * +532 +532 +532 +532 +532 +532 +532 +532 +532 +532 +532
    phrase 2 * +533 +533 +533 +533 +533 +533 +533 +533 +533 +533 +533
    phrase 2 * +534 +534 +534 +534 +534 +534 +534 +534 +534 +534 +534
    phrase 2 * +535 +535 +535 +535 +535 +535 +535 +535 +535 +535 +535
    phrase 2 * +536 +536 +536 +536 +536 +536 +536 +536 +536 +536 +536
    phrase 2 * +537 +537 +537 +537 +537 +537 +537 +537 +537 +537 +537
    phrase 2 * +538 +538 +538 +538 +538 +538 +538 +538 +538 +538 +538
    phrase 2 * +539 +539 +539 +539 +539 +539 +539 +539 +539 +539 +539
    phrase 2 * +540 +540 +540 +540 +540 +540 +540 +540 +540 +540 +540
    phrase 2 * +541 +541 +541 +541 +541 +541 +541 +541 +541 +541 +541
    phrase 2 * +542 +542 +542 +542 +542 +542 +542 +542 +542 +542 +542
    phrase 2 * +543 +543 +543 +543 +543 +543 +543 +543 +543 +543 +543
    phrase 2 * +544 +544 +544 +544 +544 +544 +544 +544 +544 +544 +544
    phrase 2 * +545 +545 +545 +545 +545 +545 +545 +545 +545 +545 +545
    phrase 2 * +546 +546 +546 +546 +546 +546 +546 +546 +546 +546 +546
    phrase 2 * +547 +547 +547 +547 +547 +547 +547 +547 +547 +547 +547
    phrase 2 * +548 +548 +548 +548 +548 +548 +548 +548 +548 +548 +548
    phrase 2 * +549 +549 +549 +549 +549 +549 +549 +549 +549 +549 +549
    phrase 2 * +550 +550 +550 +550 +550 +550 +550 +550 +550 +550 +550
    phrase 2 * +551 +551 +551 +551 +551 +551 +551 +551 +551 +551 +551
    phrase 2 * +552 +552 +552 +552 +552 +552 +552 +552 +552 +552 +552
    phrase 2 * +553 +553 +553 +553 +553 +553 +553 +553 +553 +553 +553
    phrase 2 * +554 +554 +554 +554 +554 +554 +554 +554 +554 +554 +554
    phrase 2 * +555 +555 +555 +555 +555 +555 +555 +555 +555 +555 +555
    phrase 2 * +556 +556 +556 +556 +556 +556 +556 +556 +556 +556 +556
    phrase 2 * +557 +557 +557 +557 +557 +557 +557 +557 +557 +557 +557
    phrase 2 * +558 +558 +558 +558 +558 +558 +558 +558 +558 +558 +558
    phrase 2 * +559 +559 +559 +559 +559 +559 +559 +559 +559 +559 +559
    phrase 2 * +560 +560 +560 +560 +560 +560 +560 +560 +560 +560 +560
    phrase 2 * +561 +561 +561 +561 +561 +561 +561 +561 +561 +561 +561
    phrase 2 * +562 +562 +562 +562 +562 +562 +562 +562 +562 +562 +562
    phrase 2 * +563 +563 +563 +563 +563 +563 +563 +563 +563 +563 +563
    phrase 2 * +564 +564 +564 +564 +564 +564 +564 +564 +564 +564 +564
    phrase 2 * +565 +565 +565 +565 +565 +565 +565 +565 +565 +565 +565
    phrase 2 * +566 +566 +566 +566 +566 +566 +566 +566 +566 +566 +566
    phrase 2 * +567 +567 +567 +567 +567 +567 +567 +567 +567 +567 +567
    phrase 2 * +568 +568 +568 +568 +568 +568 +568 +568 +568 +568 +568
    phrase 2 * +569 +569 +569 +569 +569 +569 +569 +569 +569 +569 +569
    phrase 2 * +570 +570 +570 +570 +570 +570 +570 +570 +570 +570 +570
    phrase 2 * +571 +571 +571 +571 +571 +571 +571 +571 +571 +571 +571
    phrase 2 * +572 +572 +572 +572 +572 +572 +572 +572 +572 +572 +572
    phrase 2 * +573 +573 +573 +573 +573 +573 +573 +573 +573 +573 +573
    phrase 2 * +574 +574 +574 +574 +574 +574 +574 +574 +574 +574 +574
    phrase 2 * +575 +575 +575 +575 +575 +575 +575 +575 +575 +575 +575
    phrase 2 * +576 +576 +576 +576 +576 +576 +576 +576 +576 +576 +576
    phrase 2 * +577 +577 +577 +577 +577 +577 +577 +577 +577 +577 +577
    phrase 2 * +578 +578 +578 +578 +578 +578 +578 +578 +578 +578 +578
    phrase 2 * +579 +579 +579 +579 +579 +579 +579 +579 +579 +579 +579
    phrase 2 * +580 +580 +580 +580 +580 +580 +580 +580 +580 +580 +580
    phrase 2 * +581 +581 +581 +581 +581 +581 +581 +581 +581 +581 +581
    phrase 2 * +582 +582 +582 +582 +582 +582 +582 +582 +582 +582 +582
    phrase 2 * +583 +583 +583 +583 +583 +583 +583 +583 +583 +583 +583
    phrase 2 * +584 +584 +584 +584 +584 +584 +584 +584 +584 +584 +584
    phrase 2 * +585 +585 +585 +585 +585 +585 +585 +585 +585 +585 +585
    phrase 2 * +586 +586 +586 +586 +586 +586 +586 +586 +586 +586 +586
    phrase 2 * +587 +587 +587 +587 +587 +587 +587 +587 +587 +587 +587
    phrase 2 * +588 +588 +588 +588 +588 +588 +588 +588 +588 +588 +588
    phrase 2 * +589 +589 +589 +589 +589 +589 +589 +589 +589 +589 +589
    phrase 2 * +590 +590 +590 +590 +590 +590 +590 +590 +590 +590 +590
    phrase 2 * +591 +591 +591 +591 +591 +591 +591 +591 +591 +591 +591
    phrase 2 * +592 +592 +592 +592 +592 +592 +592 +592 +592 +592 +592
    phrase 2 * +593 +593 +593 +593 +593 +593 +593 +593 +593 +593 +593
    phrase 2 * +594 +594 +594 +594 +594 +594 +594 +594 +594 +594 +594
    phrase 2 * +595 +595 +595 +595 +595 +595 +595 +595 +595 +595 +595
    phrase 2 * +596 +596 +596 +596 +596 +596 +596 +596 +596 +596 +596
    phrase 2 * +597 +597 +597 +597 +597 +597 +597 +597 +597 +597 +597
    phrase 2 * +598 +598 +598 +598 +598 +598 +598 +598 +598 +598 +598
    phrase 2 * +599 +599 +599 +599 +599 +599 +599 +599 +599 +599 +599
    phrase 2 * +600 +600 +600 +600 +600 +600 +600 +600 +600 +600 +600
    phrase 2 * +601 +601 +601 +601 +601 +601 +601 +601 +601 +601 +601
    phrase 2 * +602 +602 +602 +602 +602 +602 +602 +602 +602 +602 +602
    phrase 2 * +603 +603 +603 +603 +603 +603 +603 +603 +603 +603 +603
    phrase 2 * +604 +604 +604 +604 +604 +604 +604 +604 +604 +604 +604
    phrase 2 * +605 +605 +605 +605 +605 +605 +605 +605 +605 +605 +605
    phrase 2 * +606 +606 +606 +606 +606 +606 +606 +606 +606 +606 +606
    phrase 2 * +607 +607 +607 +607 +607 +607 +607 +607 +607 +607 +607
    phrase 2 * +608 +608 +608 +608 +608 +608 +608 +608 +608 +608 +608
    phrase 2 * +609 +609 +609 +609 +609 +609 +609 +609 +609 +609 +609
    phrase 2 * +610 +610 +610 +610 +610 +610 +610 +610 +610 +610 +610
    phrase 2 * +611 +611 +611 +611 +611 +611 +611 +611 +611 +611 +611
    phrase 2 * +612 +612 +612 +612 +612 +612 +612 +612 +612 +612 +612
    phrase 2 * +613 +613 +613 +613 +613 +613 +613 +613 +613 +613 +613
    phrase 2 * +614 +614 +614 +614 +614 +614 +614 +614 +614 +614 +614
    phrase 2 * +615 +615 +615 +615 +615 +615 +615 +615 +615 +615 +615
    phrase 2 * +616 +616 +616 +616 +616 +616 +616 +616 +616 +616 +616
    phrase 2 * +617 +617 +617 +617 +617 +617 +617 +617 +617 +617 +617
    phrase 2 * +618 +618 +618 +618 +618 +618 +618 +618 +618 +618 +618
    phrase 2 * +619 +619 +619 +619 +619 +619 +619 +619 +619 +619 +619
    phrase 2 * +620 +620 +620 +620 +620 +620 +620 +620 +620 +620 +620
    phrase 2 * +621 +621 +621 +621 +621 +621 +621 +621 +621 +621 +621
    phrase 2 * +622 +622 +622 +622 +622 +622 +622 +622 +622 +622 +622
    phrase 2 * +623 +623 +623 +623 +623 +623 +623 +623 +623 +623 +623
    phrase 2 * +624 +624 +624 +624 +624 +624 +624 +624 +624 +624 +624
    phrase 2 * +625 +625 +625 +625 +625 +625 +625 +625 +625 +625 +625
    phrase 2 * +626 +626 +626 +626 +626 +626 +626 +626 +626 +626 +626
    phrase 2 * +627 +627 +627 +627 +627 +627 +627 +627 +627 +627 +627
    phrase 2 * +628 +628 +628 +628 +628 +628 +628 +628 +628 +628 +628
    phrase 2 * +629 +629 +629 +629 +629 +629 +629 +629 +629 +629 +629
    phrase 2 * +630 +630 +630 +630 +630 +630 +630 +630 +630 +630 +630
    phrase 2 * +631 +631 +631 +631 +631 +631 +631 +631 +631 +631 +631
    phrase 2 * +632 +632 +632 +632 +632 +632 +632 +632 +632 +632 +632
    phrase 2 * +633 +633 +633 +633 +633 +633 +633 +633 +633 +633 +633
    phrase 2 * +634 +634 +634 +634 +634 +634 +634 +634 +634 +634 +634
    phrase 2 * +635 +635 +635 +635 +635 +635 +635 +635 +635 +635 +635
    phrase 2 * +636 +636 +636 +636 +636 +636 +636 +636 +636 +636 +636
    phrase 2 * +637 +637 +637 +637 +637 +637 +637 +637 +637 +637 +637
    phrase 2 * +638 +638 +638 +638 +638 +638 +638 +638 +638 +638 +638
    phrase 2 * +639 +639 +639 +639 +639 +639 +639 +639 +639 +639 +639
    phrase 2 * +640 +640 +640 +640 +640 +640 +640 +640 +640 +640 +640
    phrase 2 * +641 +641 +641 +641 +641 +641 +641 +641 +641 +641 +641
    phrase 2 * +642 +642 +642 +642 +642 +642 +642 +642 +642 +642 +642
    phrase 2 * +643 +643 +643 +643 +643 +643 +643 +643 +643 +643 +643
    phrase 2 * +644 +644 +644 +644 +644 +644 +644 +644 +644 +644 +644
    phrase 2 * +645 +645 +645 +645 +645 +645 +645 +645 +645 +645 +645
    phrase 2 * +646 +646 +646 +646 +646 +646 +646 +646 +646 +646 +646
    phrase 2 * +647 +647 +647 +647 +647 +647 +647 +647 +647 +647 +647
    phrase 2 * +648 +648 +648 +648 +648 +648 +648 +648 +648 +648 +648
    phrase 2 * +649 +649 +649 +649 +649 +649 +649 +649 +649 +649 +649
    phrase 2 * +650 +650 +650 +650 +650 +650 +650 +650 +650 +650 +650
    phrase 2 * +651 +651 +651 +651 +651 +651 +651 +651 +651 +651 +651
    phrase 2 * +652 +652 +652 +652 +652 +652 +652 +652 +652 +652 +652
    phrase 2 * +653 +653 +653 +653 +653 +653 +653 +653 +653 +653 +653
    phrase 2 * +654 +654 +654 +654 +654 +654 +654 +654 +654 +654 +654
    phrase 2 * +655 +655 +655 +655 +655 +655 +655 +655 +655 +655 +655
    phrase 2 * +656 +656 +656 +656 +656 +656 +656 +656 +656 +656 +656
    phrase 2 * +657 +657 +657 +657 +657 +657 +657 +657 +657 +657 +657
    phrase 2 * +658 +658 +658 +658 +658 +658 +658 +658 +658 +658 +658
    phrase 2 * +659 +659 +659 +659 +659 +659 +659 +659 +659 +659 +659
    phrase 2 * +660 +660 +660 +660 +660 +660 +660 +660 +660 +660 +660
    phrase 2 * +661 +661 +661 +661 +661 +661 +661 +661 +661 +661 +661
    phrase 2 * +662 +662 +662 +662 +662 +662 +662 +662 +662 +662 +662
    phrase 2 * +663 +663 +663 +663 +663 +663 +663 +663 +663 +663 +663
    phrase 2 * +664 +664 +664 +664 +664 +664 +664 +664 +664 +664 +664
    phrase 2 * +665 +665 +665 +665 +665 +665 +665 +665 +665 +665 +665
    phrase 2 * +666 +666 +666 +666 +666 +666 +666 +666 +666 +666 +666
    phrase 2 * +667 +667 +667 +667 +667 +667 +667 +667 +667 +667 +667
    phrase 2 * +668 +668 +668 +668 +668 +668 +668 +668 +668 +668 +668
    phrase 2 * +669 +669 +669 +669 +669 +669 +669 +669 +669 +669 +669
    phrase 2 * +670 +670 +670 +670 +670 +670 +670 +670 +670 +670 +670
    phrase 2 * +671 +671 +671 +671 +671 +671 +671 +671 +671 +671 +671
    phrase 2 * +672 +672 +672 +672 +672 +672 +672 +672 +672 +672 +672
    phrase 2 * +673 +673 +673 +673 +673 +673 +673 +673 +673 +673 +673
    phrase 2 * +674 +674 +674 +674 +674 +674 +674 +674 +674 +674 +674
    phrase 2 * +675 +675 +675 +675 +675 +675 +675 +675 +675 +675 +675
    phrase 2 * +676 +676 +676 +676 +676 +676 +676 +676 +676 +676 +676
    phrase 2 * +677 +677 +677 +677 +677 +677 +677 +677 +677 +677 +677
    phrase 2 * +678 +678 +678 +678 +678 +678 +678 +678 +678 +678 +678
    phrase 2 * +679 +679 +679 +679 +679 +679 +679 +679 +679 +679 +679
    phrase 2 * +680 +680 +680 +680 +680 +680 +680 +680 +680 +680 +680
    phrase 2 * +681 +681 +681 +681 +681 +681 +681 +681 +681 +681 +681
    phrase 2 * +682 +682 +682 +682 +682 +682 +682 +682 +682 +682 +682
    phrase 2 * +683 +683 +683 +683 +683 +683 +683 +683 +683 +683 +683
    phrase 2 * +684 +684 +684 +684 +684 +684 +684 +684 +684 +684 +684
    phrase 2 * +685 +685 +685 +685 +685 +685 +685 +685 +685 +685 +685
    phrase 2 * +686 +686 +686 +686 +686 +686 +686 +686 +686 +686 +686
    phrase 2 * +687 +687 +687 +687 +687 +687 +687 +687 +687 +687 +687
    phrase 2 * +688 +688 +688 +688 +688 +688 +688 +688 +688 +688 +688
    phrase 2 * +689 +689 +689 +689 +689 +689 +689 +689 +689 +689 +689
    phrase 2 * +690 +690 +690 +690 +690 +690 +690 +690 +690 +690 +690
    phrase 2 * +691 +691 +691 +691 +691 +691 +691 +691 +691 +691 +691
    phrase 2 * +692 +692 +692 +692 +692 +692 +692 +692 +692 +692 +692
    phrase 2 * +693 +693 +693 +693 +693 +693 +693 +693 +693 +693 +693
    phrase 2 * +694 +694 +694 +694 +694 +694 +694 +694 +694 +694 +694
    phrase 2 * +695 +695 +695 +695 +695 +695 +695 +695 +695 +695 +695
    phrase 2 * +696 +696 +696 +696 +696 +696 +696 +696 +696 +696 +696
    phrase 2 * +697 +697 +697 +697 +697 +697 +697 +697 +697 +697 +697
    phrase 2 * +698 +698 +698 +698 +698 +698 +698 +698 +698 +698 +698
    phrase 2 * +699 +699 +699 +699 +699 +699 +699 +699 +699 +699 +699
    phrase 2 * +700 +700 +700 +700 +700 +700 +700 +700 +700 +700 +700
    phrase 2 * +701 +701 +701 +701 +701 +701 +701 +701 +701 +701 +701
    phrase 2 * +702 +702 +702 +702 +702 +702 +702 +702 +702 +702 +702
    phrase 2 * +703 +703 +703 +703 +703 +703 +703 +703 +703 +703 +703
    phrase 2 * +704 +704 +704 +704 +704 +704 +704 +704 +704 +704 +704
    phrase 2 * +705 +705 +705 +705 +705 +705 +705 +705 +705 +705 +705
    phrase 2 * +706 +706 +706 +706 +706 +706 +706 +706 +706 +706 +706
    phrase 2 * +707 +707 +707 +707 +707 +707 +707 +707 +707 +707 +707
    phrase 2 * +708 +708 +708 +708 +708 +708 +708 +708 +708 +708 +708
    phrase 2 * +709 +709 +709 +709 +709 +709 +709 +709 +709 +709 +709
    phrase 2 * +710 +710 +710 +710 +710 +710 +710 +710 +710 +710 +710
    phrase 2 * +711 +711 +711 +711 +711 +711 +711 +711 +711 +711 +711
    phrase 2 * +712 +712 +712 +712 +712 +712 +712 +712 +712 +712 +712
    phrase 2 * +713 +713 +713 +713 +713 +713 +713 +713 +713 +713 +713
    phrase 2 * +714 +714 +714 +714 +714 +714 +714 +714 +714 +714 +714
    phrase 2 * +715 +715 +715 +715 +715 +715 +715 +715 +715 +715 +715
    phrase 2 * +716 +716 +716 +716 +716 +716 +716 +716 +716 +716 +716
    phrase 2 * +717 +717 +717 +717 +717 +717 +717 +717 +717 +717 +717
    phrase 2 * +718 +718 +718 +718 +718 +718 +718 +718 +718 +718 +718
    phrase 2 * +719 +719 +719 +719 +719 +719 +719 +719 +719 +719 +719
    phrase 2 * +720 +720 +720 +720 +720 +720 +720 +720 +720 +720 +720
    phrase 2 * +721 +721 +721 +721 +721 +721 +721 +721 +721 +721 +721
    phrase 2 * +722 +722 +722 +722 +722 +722 +722 +722 +722 +722 +722
    phrase 2 * +723 +723 +723 +723 +723 +723 +723 +723 +723 +723 +723
    phrase 2 * +724 +724 +724 +724 +724 +724 +724 +724 +724 +724 +724
    phrase 2 * +725 +725 +725 +725 +725 +725 +725 +725 +725 +725 +725
    phrase 2 * +726 +726 +726 +726 +726 +726 +726 +726 +726 +726 +726
    phrase 2 * +727 +727 +727 +727 +727 +727 +727 +727 +727 +727 +727
    phrase 2 * +728 +728 +728 +728 +728 +728 +728 +728 +728 +728 +728
    phrase 2 * +729 +729 +729 +729 +729 +729 +729 +729 +729 +729 +729
    phrase 2 * +730 +730 +730 +730 +730 +730 +730 +730 +730 +730 +730
    phrase 2 * +731 +731 +731 +731 +731 +731 +731 +731 +731 +731 +731
    phrase 2 * +732 +732 +732 +732 +732 +732 +732 +732 +732 +732 +732
    phrase 2 * +733 +733 +733 +733 +733 +733 +733 +733 +733 +733 +733
    phrase 2 * +734 +734 +734 +734 +734 +734 +734 +734 +734 +734 +734
    phrase 2 * +735 +735 +735 +735 +735 +735 +735 +735 +735 +735 +735
    phrase 2 * +736 +736 +736 +736 +736 +736 +736 +736 +736 +736 +736
    phrase 2 * +737 +737 +737 +737 +737 +737 +737 +737 +737 +737 +737
    phrase 2 * +738 +738 +738 +738 +738 +738 +738 +738 +738 +738 +738
    phrase 2 * +739 +739 +739 +739 +739 +739 +739 +739 +739 +739 +739
    phrase 2 * +740 +740 +740 +740 +740 +740 +740 +740 +740 +740 +740
    phrase 2 * +741 +741 +741 +741 +741 +741 +741 +741 +741 +741 +741
    phrase 2 * +742 +742 +742 +742 +742 +742 +742 +742 +742 +742 +742
    phrase 2 * +743 +743 +743 +743 +743 +743 +743 +743 +743 +743 +743
    phrase 2 * +744 +744 +744 +744 +744 +744 +744 +744 +744 +744 +744
    phrase 2 * +745 +745 +745 +745 +745 +745 +745 +745 +745 +745 +745
    phrase 2 * +746 +746 +746 +746 +746 +746 +746 +746 +746 +746 +746
    phrase 2 * +747 +747 +747 +747 +747 +747 +747 +747 +747 +747 +747
    phrase 2 * +748 +748 +748 +748 +748 +748 +748 +748 +748 +748 +748
    phrase 2 * +749 +749 +749 +749 +749 +749 +749 +749 +749 +749 +749
    phrase 2 * +750 +750 +750 +750 +750 +750 +750 +750 +750 +750 +750
    phrase 2 * +751 +751 +751 +751 +751 +751 +751 +751 +751 +751 +751
    phrase 2 * +752 +752 +752 +752 +752 +752 +752 +752 +752 +752 +752
    phrase 2 * +753 +753 +753 +753 +753 +753 +753 +753 +753 +753 +753
    phrase 2 * +754 +754 +754 +754 +754 +754 +754 +754 +754 +754 +754
    phrase 2 * +755 +755 +755 +755 +755 +755 +755 +755 +755 +755 +755
    phrase 2 * +756 +756 +756 +756 +756 +756 +756 +756 +756 +756 +756
    phrase 2 * +757 +757 +757 +757 +757 +757 +757 +757 +757 +757 +757
    phrase 2 * +758 +758 +758 +758 +758 +758 +758 +758 +758 +758 +758
    phrase 2 * +759 +759 +759 +759 +759 +759 +759 +759 +759 +759 +759
    phrase 2 * +760 +760 +760 +760 +760 +760 +760 +760 +760 +760 +760
    phrase 2 * +761 +761 +761 +761 +761 +761 +761 +761 +761 +761 +761
    phrase 2 * +762 +762 +762 +762 +762 +762 +762 +762 +762 +762 +762
    phrase 2 * +763 +763 +763 +763 +763 +763 +763 +763 +763 +763 +763
    phrase 2 * +764 +764 +764 +764 +764 +764 +764 +764 +764 +764 +764
    phrase 2 * +765 +765 +765 +765 +765 +765 +765 +765 +765 +765 +765
    phrase 2 * +766 +766 +766 +766 +766 +766 +766 +766 +766 +766 +766
    phrase 2 * +767 +767 +767 +767 +767 +767 +767 +767 +767 +767 +767
    phrase 2 * +768 +768 +768 +768 +768 +768 +768 +768 +768 +768 +768
    phrase 2 * +769 +769 +769 +769 +769 +769 +769 +769 +769 +769 +769
    phrase 2 * +770 +770 +770 +770 +770 +770 +770 +770 +770 +770 +770
    phrase 2 * +771 +771 +771 +771 +771 +771 +771 +771 +771 +771 +771
    phrase 2 * +772 +772 +772 +772 +772 +772 +772 +772 +772 +772 +772
    phrase 2 * +773 +773 +773 +773 +773 +773 +773 +773 +773 +773 +773
    phrase 2 * +774 +774 +774 +774 +774 +774 +774 +774 +774 +774 +774
    phrase 2 * +775 +775 +775 +775 +775 +775 +775 +775 +775 +775 +775
    phrase 2 * +776 +776 +776 +776 +776 +776 +776 +776 +776 +776 +776
    phrase 2 * +777 +777 +777 +777 +777 +777 +777 +777 +777 +777 +777
    phrase 2 * +778 +778 +778 +778 +778 +778 +778 +778 +778 +778 +778
    phrase 2 * +779 +779 +779 +779 +779 +779 +779 +779 +779 +779 +779
    phrase 2 * +780 +780 +780 +780 +780 +780 +780 +780 +780 +780 +780
    phrase 2 * +781 +781 +781 +781 +781 +781 +781 +781 +781 +781 +781
    phrase 2 * +782 +782 +782 +782 +782 +782 +782 +782 +782 +782 +782
    phrase 2 * +783 +783 +783 +783 +783 +783 +783 +783 +783 +783 +783
    phrase 2 * +784 +784 +784 +784 +784 +784 +784 +784 +784 +784 +784
    phrase 2 * +785 +785 +785 +785 +785 +785 +785 +785 +785 +785 +785
    phrase 2 * +786 +786 +786 +786 +786 +786 +786 +786 +786 +786 +786
    phrase 2 * +787 +787 +787 +787 +787 +787 +787 +787 +787 +787 +787
    phrase 2 * +788 +788 +788 +788 +788 +788 +788 +788 +788 +788 +788
    phrase 2 * +789 +789 +789 +789 +789 +789 +789 +789 +789 +789 +789
    phrase 2 * +790 +790 +790 +790 +790 +790 +790 +790 +790 +790 +790
    phrase 2 * +791 +791 +791 +791 +791 +791 +791 +791 +791 +791 +791
    phrase 2 * +792 +792 +792 +792 +792 +792 +792 +792 +792 +792 +792
    phrase 2 * +793 +793 +793 +793 +793 +793 +793 +793 +793 +793 +793
    phrase 2 * +794 +794 +794 +794 +794 +794 +794 +794 +794 +794 +794
    phrase 2 * +795 +795 +795 +795 +795 +795 +795 +795 +795 +795 +795
    phrase 2 * +796 +796 +796 +796 +796 +796 +796 +796 +796 +796 +796
    phrase 2 * +797 +797 +797 +797 +797 +797 +797 +797 +797 +797 +797
    phrase 2 * +798 +798 +798 +798 +798 +798 +798 +798 +798 +798 +798
    phrase 2 * +799 +799 +799 +799 +799 +799 +799 +799 +799 +799 +799
    phrase 2 * +800 +800 +800 +800 +800 +800 +800 +800 +800 +800 +800
    phrase 2 * +801 +801 +801 +801 +801 +801 +801 +801 +801 +801 +801
    phrase 2 * +802 +802 +802 +802 +802 +802 +802 +802 +802 +802 +802
    phrase 2 * +803 +803 +803 +803 +803 +803 +803 +803 +803 +803 +803
    phrase 2 * +804 +804 +804 +804 +804 +804 +804 +804 +804 +804 +804
    phrase 2 * +805 +805 +805 +805 +805 +805 +805 +805 +805 +805 +805
    phrase 2 * +806 +806 +806 +806 +806 +806 +806 +806 +806 +806 +806
    phrase 2 * +807 +807 +807 +807 +807 +807 +807 +807 +807 +807 +807
    phrase 2 * +808 +808 +808 +808 +808 +808 +808 +808 +808 +808 +808
    phrase 2 * +809 +809 +809 +809 +809 +809 +809 +809 +809 +809 +809
    phrase 2 * +810 +810 +810 +810 +810 +810 +810 +810 +810 +810 +810
    phrase 2 * +811 +811 +811 +811 +811 +811 +811 +811 +811 +811 +811
    phrase 2 * +812 +812 +812 +812 +812 +812 +812 +812 +812 +812 +812
    phrase 2 * +813 +813 +813 +813 +813 +813 +813 +813 +813 +813 +813
    phrase 2 * +814 +814 +814 +814 +814 +814 +814 +814 +814 +814 +814
    phrase 2 * +815 +815 +815 +815 +815 +815 +815 +815 +815 +815 +815
    phrase 2 * +816 +816 +816 +816 +816 +816 +816 +816 +816 +816 +816
    phrase 2 * +817 +817 +817 +817 +817 +817 +817 +817 +817 +817 +817
    phrase 2 * +818 +818 +818 +818 +818 +818 +818 +818 +818 +818 +818
    phrase 2 * +819 +819 +819 +819 +819 +819 +819 +819 +819 +819 +819
    phrase 2 * +820 +820 +820 +820 +820 +820 +820 +820 +820 +820 +820
    phrase 2 * +821 +821 +821 +821 +821 +821 +821 +821 +821 +821 +821
    phrase 2 * +822 +822 +822 +822 +822 +822 +822 +822 +822 +822 +822
    phrase 2 * +823 +823 +823 +823 +823 +823 +823 +823 +823 +823 +823
    phrase 2 * +824 +824 +824 +824 +824 +824 +824 +824 +824 +824 +824
    phrase 2 * +825 +825 +825 +825 +825 +825 +825 +825 +825 +825 +825
    phrase 2 * +826 +826 +826 +826 +826 +826 +826 +826 +826 +826 +826
    phrase 2 * +827 +827 +827 +827 +827 +827 +827 +827 +827 +827 +827
    phrase 2 * +828 +828 +828 +828 +828 +828 +828 +828 +828 +828 +828
    phrase 2 * +829 +829 +829 +829 +829 +829 +829 +829 +829 +829 +829
    phrase 2 * +830 +830 +830 +830 +830 +830 +830 +830 +830 +830 +830
    phrase 2 * +831 +831 +831 +831 +831 +831 +831 +831 +831 +831 +831
    phrase 2 * +832 +832 +832 +832 +832 +832 +832 +832 +832 +832 +832
    phrase 2 * +833 +833 +833 +833 +833 +833 +833 +833 +833 +833 +833
    phrase 2 * +834 +834 +834 +834 +834 +834 +834 +834 +834 +834 +834
    phrase 2 * +835 +835 +835 +835 +835 +835 +835 +835 +835 +835 +835
    phrase 2 * +836 +836 +836 +836 +836 +836 +836 +836 +836 +836 +836
    phrase 2 * +837 +837 +837 +837 +837 +837 +837 +837 +837 +837 +837
    phrase 2 * +838 +838 +838 +838 +838 +838 +838 +838 +838 +838 +838
    phrase 2 * +839 +839 +839 +839 +839 +839 +839 +839 +839 +839 +839
    phrase 2 * +840 +840 +840 +840 +840 +840 +840 +840 +840 +840 +840
    phrase 2 * +841 +841 +841 +841 +841 +841 +841 +841 +841 +841 +841
    phrase 2 * +842 +842 +842 +842 +842 +842 +842 +842 +842 +842 +842
    phrase 2 * +843 +843 +843 +843 +843 +843 +843 +843 +843 +843 +843
    phrase 2 * +844 +844 +844 +844 +844 +844 +844 +844 +844 +844 +844
    phrase 2 * +845 +845 +845 +845 +845 +845 +845 +845 +845 +845 +845
    phrase 2 * +846 +846 +846 +846 +846 +846 +846 +846 +846 +846 +846
    phrase 2 * +847 +847 +847 +847 +847 +847 +847 +847 +847 +847 +847
    phrase 2 * +848 +848 +848 +848 +848 +848 +848 +848 +848 +848 +848
    phrase 2 * +849 +849 +849 +849 +849 +849 +849 +849 +849 +849 +849
    phrase 2 * +850 +850 +850 +850 +850 +850 +850 +850 +850 +850 +850
    phrase 2 * +851 +851 +851 +851 +851 +851 +851 +851 +851 +851 +851
    phrase 2 * +852 +852 +852 +852 +852 +852 +852 +852 +852 +852 +852
    phrase 2 * +853 +853 +853 +853 +853 +853 +853 +853 +853 +853 +853
    phrase 2 * +854 +854 +854 +854 +854 +854 +854 +854 +854 +854 +854
    phrase 2 * +855 +855 +855 +855 +855 +855 +855 +855 +855 +855 +855
    phrase 2 * +856 +856 +856 +856 +856 +856 +856 +856 +856 +856 +856
    phrase 2 * +857 +857 +857 +857 +857 +857 +857 +857 +857 +857 +857
    phrase 2 * +858 +858 +858 +858 +858 +858 +858 +858 +858 +858 +858
    phrase 2 * +859 +859 +859 +859 +859 +859 +859 +859 +859 +859 +859
    phrase 2 * +860 +860 +860 +860 +860 +860 +860 +860 +860 +860 +860
    phrase 2 * +861 +861 +861 +861 +861 +861 +861 +861 +861 +861 +861
    phrase 2 * +862 +862 +862 +862 +862 +862 +862 +862 +862 +862 +862
    phrase 2 * +863 +863 +863 +863 +863 +863 +863 +863 +863 +863 +863
    phrase 2 * +864 +864 +864 +864 +864 +864 +864 +864 +864 +864 +864
    phrase 2 * +865 +865 +865 +865 +865 +865 +865 +865 +865 +865 +865
    phrase 2 * +866 +866 +866 +866 +866 +866 +866 +866 +866 +866 +866
    phrase 2 * +867 +867 +867 +867 +867 +867 +867 +867 +867 +867 +867
    phrase 2 * +868 +868 +868 +868 +868 +868 +868 +868 +868 +868 +868
    phrase 2 * +869 +869 +869 +869 +869 +869 +869 +869 +869 +869 +869
    phrase 2 * +870 +870 +870 +870 +870 +870 +870 +870 +870 +870 +870
    phrase 2 * +871 +871 +871 +871 +871 +871 +871 +871 +871 +871 +871
    phrase 2 * +872 +872 +872 +872 +872 +872 +872 +872 +872 +872 +872
    phrase 2 * +873 +873 +873 +873 +873 +873 +873 +873 +873 +873 +873
    phrase 2 * +874 +874 +874 +874 +874 +874 +874 +874 +874 +874 +874
    phrase 2 * +875 +875 +875 +875 +875 +875 +875 +875 +875 +875 +875
    phrase 2 * +876 +876 +876 +876 +876 +876 +876 +876 +876 +876 +876
    phrase 2 * +877 +877 +877 +877 +877 +877 +877 +877 +877 +877 +877
    phrase 2 * +878 +878 +878 +878 +878 +878 +878 +878 +878 +878 +878
    phrase 2 * +879 +879 +879 +879 +879 +879 +879 +879 +879 +879 +879
    phrase 2 * +880 +880 +880 +880 +880 +880 +880 +880 +880 +880 +880
    phrase 2 * +881 +881 +881 +881 +881 +881 +881 +881 +881 +881 +881
    phrase 2 * +882 +882 +882 +882 +882 +882 +882 +882 +882 +882 +882
    phrase 2 * +883 +883 +883 +883 +883 +883 +883 +883 +883 +883 +883
    phrase 2 * +884 +884 +884 +884 +884 +884 +884 +884 +884 +884 +884
    phrase 2 * +885 +885 +885 +885 +885 +885 +885 +885 +885 +885 +885
    phrase 2 * +886 +886 +886 +886 +886 +886 +886 +886 +886 +886 +886
    phrase 2 * +887 +887 +887 +887 +887 +887 +887 +887 +887 +887 +887
    phrase 2 * +888 +888 +888 +888 +888 +888 +888 +888 +888 +888 +888
    phrase 2 * +889 +889 +889 +889 +889 +889 +889 +889 +889 +889 +889
    phrase 2 * +890 +890 +890 +890 +890 +890 +890 +890 +890 +890 +890
    phrase 2 * +891 +891 +891 +891 +891 +891 +891 +891 +891 +891 +891
    phrase 2 * +892 +892 +892 +892 +892 +892 +892 +892 +892 +892 +892
    phrase 2 * +893 +893 +893 +893 +893 +893 +893 +893 +893 +893 +893
    phrase 2 * +894 +894 +894 +894 +894 +894 +894 +894 +894 +894 +894
    phrase 2 * +895 +895 +895 +895 +895 +895 +895 +895 +895 +895 +895
    phrase 2 * +896 +896 +896 +896 +896 +896 +896 +896 +896 +896 +896
    phrase 2 * +897 +897 +897 +897 +897 +897 +897 +897 +897 +897 +897
    phrase 2 * +898 +898 +898 +898 +898 +898 +898 +898 +898 +898 +898
    phrase 2 * +899 +899 +899 +899 +899 +899 +899 +899 +899 +899 +899
    phrase 2 * +900 +900 +900 +900 +900 +900 +900 +900 +900 +900 +900
    phrase 2 * +901 +901 +901 +901 +901 +901 +901 +901 +901 +901 +901
    phrase 2 * +902 +902 +902 +902 +902 +902 +902 +902 +902 +902 +902
    phrase 2 * +903 +903 +903 +903 +903 +903 +903 +903 +903 +903 +903
    phrase 2 * +904 +904 +904 +904 +904 +904 +904 +904 +904 +904 +904
    phrase 2 * +905 +905 +905 +905 +905 +905 +905 +905 +905 +905 +905
    phrase 2 * +906 +906 +906 +906 +906 +906 +906 +906 +906 +906 +906
    phrase 2 * +907 +907 +907 +907 +907 +907 +907 +907 +907 +907 +907
    phrase 2 * +908 +908 +908 +908 +908 +908 +908 +908 +908 +908 +908
    phrase 2 * +909 +909 +909 +909 +909 +909 +909 +909 +909 +909 +909
    phrase 2 * +910 +910 +910 +910 +910 +910 +910 +910 +910 +910 +910
    phrase 2 * +911 +911 +911 +911 +911 +911 +911 +911 +911 +911 +911
    phrase 2 * +912 +912 +912 +912 +912 +912 +912 +912 +912 +912 +912
    phrase 2 * +913 +913 +913 +913 +913 +913 +913 +913 +913 +913 +913
    phrase 2 * +914 +914 +914 +914 +914 +914 +914 +914 +914 +914 +914
    phrase 2 * +915 +915 +915 +915 +915 +915 +915 +915 +915 +915 +915
    phrase 2 * +916 +916 +916 +916 +916 +916 +916 +916 +916 +916 +916
    phrase 2 * +917 +917 +917 +917 +917 +917 +917 +917 +917 +917 +917
    phrase 2 * +918 +918 +918 +918 +918 +918 +918 +918 +918 +918 +918
    phrase 2 * +919 +919 +919 +919 +919 +919 +919 +919 +919 +919 +919
    phrase 2 * +920 +920 +920 +920 +920 +920 +920 +920 +920 +920 +920
    phrase 2 * +921 +921 +921 +921 +921 +921 +921 +921 +921 +921 +921
    phrase 2 * +922 +922 +922 +922 +922 +922 +922 +922 +922 +922 +922
    phrase 2 * +923 +923 +923 +923 +923 +923 +923 +923 +923 +923 +923
    phrase 2 * +924 +924 +924 +924 +924 +924 +924 +924 +924 +924 +924
    phrase 2 * +925 +925 +925 +925 +925 +925 +925 +925 +925 +925 +925
    phrase 2 * +926 +926 +926 +926 +926 +926 +926 +926 +926 +926 +926
    phrase 2 * +927 +927 +927 +927 +927 +927 +927 +927 +927 +927 +927
    phrase 2 * +928 +928 +928 +928 +928 +928 +928 +928 +928 +928 +928
    phrase 2 * +929 +929 +929 +929 +929 +929 +929 +929 +929 +929 +929
    phrase 2 * +930 +930 +930 +930 +930 +930 +930 +930 +930 +930 +930
    phrase 2 * +931 +931 +931 +931 +931 +931 +931 +931 +931 +931 +931
    phrase 2 * +932 +932 +932 +932 +932 +932 +932 +932 +932 +932 +932
    phrase 2 * +933 +933 +933 +933 +933 +933 +933 +933 +933 +933 +933
    phrase 2 * +934 +934 +934 +934 +934 +934 +934 +934 +934 +934 +934
    phrase 2 * +935 +935 +935 +935 +935 +935 +935 +935 +935 +935 +935
    phrase 2 * +936 +936 +936 +936 +936 +936 +936 +936 +936 +936 +936
    phrase 2 * +937 +937 +937 +937 +937 +937 +937 +937 +937 +937 +937
    phrase 2 * +938 +938 +938 +938 +938 +938 +938 +938 +938 +938 +938
    phrase 2 * +939 +939 +939 +939 +939 +939 +939 +939 +939 +939 +939
    phrase 2 * +940 +940 +940 +940 +940 +940 +940 +940 +940 +940 +940
    phrase 2 * +941 +941 +941 +941 +941 +941 +941 +941 +941 +941 +941
    phrase 2 * +942 +942 +942 +942 +942 +942 +942 +942 +942 +942 +942
    phrase 2 * +943 +943 +943 +943 +943 +943 +943 +943 +943 +943 +943
    phrase 2 * +944 +944 +944 +944 +944 +944 +944 +944 +944 +944 +944
    phrase 2 * +945 +945 +945 +945 +945 +945 +945 +945 +945 +945 +945
    phrase 2 * +946 +946 +946 +946 +946 +946 +946 +946 +946 +946 +946
    phrase 2 * +947 +947 +947 +947 +947 +947 +947 +947 +947 +947 +947
    phrase 2 * +948 +948 +948 +948 +948 +948 +948 +948 +948 +948 +948
    phrase 2 * +949 +949 +949 +949 +949 +949 +949 +949 +949 +949 +949
    phrase 2 * +950 +950 +950 +950 +950 +950 +950 +950 +950 +950 +950
    phrase 2 * +951 +951 +951 +951 +951 +951 +951 +951 +951 +951 +951
    phrase 2 * +952 +952 +952 +952 +952 +952 +952 +952 +952 +952 +952
    phrase 2 * +953 +953 +953 +953 +953 +953 +953 +953 +953 +953 +953
    phrase 2 * +954 +954 +954 +954 +954 +954 +954 +954 +954 +954 +954
    phrase 2 * +955 +955 +955 +955 +955 +955 +955 +955 +955 +955 +955
    phrase 2 * +956 +956 +956 +956 +956 +956 +956 +956 +956 +956 +956
    phrase 2 * +957 +957 +957 +957 +957 +957 +957 +957 +957 +957 +957
    phrase 2 * +958 +958 +958 +958 +958 +958 +958 +958 +958 +958 +958
    phrase 2 * +959 +959 +959 +959 +959 +959 +959 +959 +959 +959 +959
    phrase 2 * +960 +960 +960 +960 +960 +960 +960 +960 +960 +960 +960
    phrase 2 * +961 +961 +961 +961 +961 +961 +961 +961 +961 +961 +961
    phrase 2 * +962 +962 +962 +962 +962 +962 +962 +962 +962 +962 +962
    phrase 2 * +963 +963 +963 +963 +963 +963 +963 +963 +963 +963 +963
    phrase 2 * +964 +964 +964 +964 +964 +964 +964 +964 +964 +964 +964
    phrase 2 * +965 +965 +965 +965 +965 +965 +965 +965 +965 +965 +965
    phrase 2 * +966 +966 +966 +966 +966 +966 +966 +966 +966 +966 +966
    phrase 2 * +967 +967 +967 +967 +967 +967 +967 +967 +967 +967 +967
    phrase 2 * +968 +968 +968 +968 +968 +968 +968 +968 +968 +968 +968
    phrase 2 * +969 +969 +969 +969 +969 +969 +969 +969 +969 +969 +969
    phrase 2 * +970 +970 +970 +970 +970 +970 +970 +970 +970 +970 +970
    phrase 2 * +971 +971 +971 +971 +971 +971 +971 +971 +971 +971 +971
    phrase 2 * +972 +972 +972 +972 +972 +972 +972 +972 +972 +972 +972
    phrase 2 * +973 +973 +973 +973 +973 +973 +973 +973 +973 +973 +973
    phrase 2 * +974 +974 +974 +974 +974 +974 +974 +974 +974 +974 +974
    phrase 2 * +975 +975 +975 +975 +975 +975 +975 +975 +975 +975 +975
    phrase 2 * +976 +976 +976 +976 +976 +976 +976 +976 +976 +976 +976
    phrase 2 * +977 +977 +977 +977 +977 +977 +977 +977 +977 +977 +977
    phrase 2 * +978 +978 +978 +978 +978 +978 +978 +978 +978 +978 +978
    phrase 2 * +979 +979 +979 +979 +979 +979 +979 +979 +979 +979 +979
    phrase 2 * +980 +980 +980 +980 +980 +980 +980 +980 +980 +980 +980
    phrase 2 * +981 +981 +981 +981 +981 +981 +981 +981 +981 +981 +981
    phrase 2 * +982 +982 +982 +982 +982 +982 +982 +982 +982 +982 +982
    phrase 2 * +983 +983 +983 +983 +983 +983 +983 +983 +983 +983 +983
    phrase 2 * +984 +984 +984 +984 +984 +984 +984 +984 +984 +984 +984
    phrase 2 * +985 +985 +985 +985 +985 +985 +985 +985 +985 +985 +985
    phrase 2 * +986 +986 +986 +986 +986 +986 +986 +986 +986 +986 +986
    phrase 2 * +987 +987 +987 +987 +987 +987 +987 +987 +987 +987 +987
    phrase 2 * +988 +988 +988 +988 +988 +988 +988 +988 +988 +988 +988
    phrase 2 * +989 +989 +989 +989 +989 +989 +989 +989 +989 +989 +989
    phrase 2 * +990 +990 +990 +990 +990 +990 +990 +990 +990 +990 +990
    phrase 2 * +991 +991 +991 +991 +991 +991 +991 +991 +991 +991 +991
    phrase 2 * +992 +992 +992 +992 +992 +992 +992 +992 +992 +992 +992
    phrase 2 * +993 +993 +993 +993 +993 +993 +993 +993 +993 +993 +993
    phrase 2 * +994 +994 +994 +994 +994 +994 +994 +994 +994 +994 +994
    phrase 2 * +995 +995 +995 +995 +995 +995 +995 +995 +995 +995 +995
    phrase 2 * +996 +996 +996 +996 +996 +996 +996 +996 +996 +996 +996
    phrase 2 * +997 +997 +997 +997 +997 +997 +997 +997 +997 +997 +997
    phrase 2 * +998 +998 +998 +998 +998 +998 +998 +998 +998 +998 +998
    phrase 2 * +999 +999 +999 +999 +999 +999 +999 +999 +999 +999 +999
    phrase 2 * +1000 +1000 +1000 +1000 +1000 +1000 +1000 +1000 +1000 +1000 +1000
    phrase 2 * +1001 +1001 +1001 +1001 +1001 +1001 +1001 +1001 +1001 +1001 +1001
    phrase 2 * +1002 +1002 +1002 +1002 +1002 +1002 +1002 +1002 +1002 +1002 +1002
    phrase 2 * +1003 +1003 +1003 +1003 +1003 +1003 +1003 +1003 +1003 +1003 +1003
    phrase 2 * +1004 +1004 +1004 +1004 +1004 +1004 +1004 +1004 +1004 +1004 +1004
    phrase 2 * +1005 +1005 +1005 +1005 +1005 +1005 +1005 +1005 +1005 +1005 +1005
    phrase 2 * +1006 +1006 +1006 +1006 +1006 +1006 +1006 +1006 +1006 +1006 +1006
    phrase 2 * +1007 +1007 +1007 +1007 +1007 +1007 +1007 +1007 +1007 +1007 +1007
    phrase 2 * +1008 +1008 +1008 +1008 +1008 +1008 +1008 +1008 +1008 +1008 +1008
    phrase 2 * +1009 +1009 +1009 +1009 +1009 +1009 +1009 +1009 +1009 +1009 +1009
    phrase 2 * +1010 +1010 +1010 +1010 +1010 +1010 +1010 +1010 +1010 +1010 +1010
    phrase 2 * +1011 +1011 +1011 +1011 +1011 +1011 +1011 +1011 +1011 +1011 +1011
    phrase 2 * +1012 +1012 +1012 +1012 +1012 +1012 +1012 +1012 +1012 +1012 +1012
    phrase 2 * +1013 +1013 +1013 +1013 +1013 +1013 +1013 +1013 +1013 +1013 +1013
    phrase 2 * +1014 +1014 +1014 +1014 +1014 +1014 +1014 +1014 +1014 +1014 +1014
    phrase 2 * +1015 +1015 +1015 +1015 +1015 +1015 +1015 +1015 +1015 +1015 +1015
    phrase 2 * +1016 +1016 +1016 +1016 +1016 +1016 +1016 +1016 +1016 +1016 +1016
    phrase 2 * +1017 +1017 +1017 +1017 +1017 +1017 +1017 +1017 +1017 +1017 +1017
    phrase 2 * +1018 +1018 +1018 +1018 +1018 +1018 +1018 +1018 +1018 +1018 +1018
    phrase 2 * +1019 +1019 +1019 +1019 +1019 +1019 +1019 +1019 +1019 +1019 +1019
    phrase 2 * +1020 +1020 +1020 +1020 +1020 +1020 +1020 +1020 +1020 +1020 +1020
    phrase 2 * +1021 +1021 +1021 +1021 +1021 +1021 +1021 +1021 +1021 +1021 +1021
    phrase 2 * +1022 +1022 +1022 +1022 +1022 +1022 +1022 +1022 +1022 +1022 +1022
    phrase 2 * +1023 +1023 +1023 +1023 +1023 +1023 +1023 +1023 +1023 +1023 +1023
    phrase 2 * +1024 +1024 +1024 +1024 +1024 +1024 +1024 +1024 +1024 +1024 +1024
    phrase 1 * -64 -64 -64 -64 -64 -64 -64 -64 -64 -64 *
    phrase 1 * -63 -63 -63 -63 -63 -63 -63 -63 -63 -63 *
    phrase 1 * -62 -62 -62 -62 -62 -62 -62 -62 -62 -62 *
    phrase 1 * -61 -61 -61 -61 -61 -61 -61 -61 -61 -61 *
    phrase 1 * -60 -60 -60 -60 -60 -60 -60 -60 -60 -60 *
    phrase 1 * -59 -59 -59 -59 -59 -59 -59 -59 -59 -59 *
    phrase 1 * -58 -58 -58 -58 -58 -58 -58 -58 -58 -58 *
    phrase 1 * -57 -57 -57 -57 -57 -57 -57 -57 -57 -57 *
    phrase 1 * -56 -56 -56 -56 -56 -56 -56 -56 -56 -56 *
    phrase 1 * -55 -55 -55 -55 -55 -55 -55 -55 -55 -55 *
    phrase 1 * -54 -54 -54 -54 -54 -54 -54 -54 -54 -54 *
    phrase 1 * -53 -53 -53 -53 -53 -53 -53 -53 -53 -53 *
    phrase 1 * -52 -52 -52 -52 -52 -52 -52 -52 -52 -52 *
    phrase 1 * -51 -51 -51 -51 -51 -51 -51 -51 -51 -51 *
    phrase 1 * -50 -50 -50 -50 -50 -50 -50 -50 -50 -50 *
    phrase 1 * -49 -49 -49 -49 -49 -49 -49 -49 -49 -49 *
    phrase 1 * -48 -48 -48 -48 -48 -48 -48 -48 -48 -48 *
    phrase 1 * -47 -47 -47 -47 -47 -47 -47 -47 -47 -47 *
    phrase 1 * -46 -46 -46 -46 -46 -46 -46 -46 -46 -46 *
    phrase 1 * -45 -45 -45 -45 -45 -45 -45 -45 -45 -45 *
    phrase 1 * -44 -44 -44 -44 -44 -44 -44 -44 -44 -44 *
    phrase 1 * -43 -43 -43 -43 -43 -43 -43 -43 -43 -43 *
    phrase 1 * -42 -42 -42 -42 -42 -42 -42 -42 -42 -42 *
    phrase 1 * -41 -41 -41 -41 -41 -41 -41 -41 -41 -41 *
    phrase 1 * -40 -40 -40 -40 -40 -40 -40 -40 -40 -40 *
    phrase 1 * -39 -39 -39 -39 -39 -39 -39 -39 -39 -39 *
    phrase 1 * -38 -38 -38 -38 -38 -38 -38 -38 -38 -38 *
    phrase 1 * -37 -37 -37 -37 -37 -37 -37 -37 -37 -37 *
    phrase 1 * -36 -36 -36 -36 -36 -36 -36 -36 -36 -36 *
    phrase 1 * -35 -35 -35 -35 -35 -35 -35 -35 -35 -35 *
    phrase 1 * -34 -34 -34 -34 -34 -34 -34 -34 -34 -34 *
    phrase 1 * -33 -33 -33 -33 -33 -33 -33 -33 -33 -33 *
    phrase 1 * -32 -32 -32 -32 -32 -32 -32 -32 -32 -32 *
    phrase 1 * -31 -31 -31 -31 -31 -31 -31 -31 -31 -31 *
    phrase 1 * -30 -30 -30 -30 -30 -30 -30 -30 -30 -30 *
    phrase 1 * -29 -29 -29 -29 -29 -29 -29 -29 -29 -29 *
    phrase 1 * -28 -28 -28 -28 -28 -28 -28 -28 -28 -28 *
    phrase 1 * -27 -27 -27 -27 -27 -27 -27 -27 -27 -27 *
    phrase 1 * -26 -26 -26 -26 -26 -26 -26 -26 -26 -26 *
    phrase 1 * -25 -25 -25 -25 -25 -25 -25 -25 -25 -25 *
    phrase 1 * -24 -24 -24 -24 -24 -24 -24 -24 -24 -24 *
    phrase 1 * -23 -23 -23 -23 -23 -23 -23 -23 -23 -23 *
    phrase 1 * -22 -22 -22 -22 -22 -22 -22 -22 -22 -22 *
    phrase 1 * -21 -21 -21 -21 -21 -21 -21 -21 -21 -21 *
    phrase 1 * -20 -20 -20 -20 -20 -20 -20 -20 -20 -20 *
    phrase 1 * -19 -19 -19 -19 -19 -19 -19 -19 -19 -19 *
    phrase 1 * -18 -18 -18 -18 -18 -18 -18 -18 -18 -18 *
    phrase 1 * -17 -17 -17 -17 -17 -17 -17 -17 -17 -17 *
    phrase 1 * -16 -16 -16 -16 -16 -16 -16 -16 -16 -16 *
    phrase 1 * -15 -15 -15 -15 -15 -15 -15 -15 -15 -15 *
    phrase 1 * -14 -14 -14 -14 -14 -14 -14 -14 -14 -14 *
    phrase 1 * -13 -13 -13 -13 -13 -13 -13 -13 -13 -13 *
    phrase 1 * -12 -12 -12 -12 -12 -12 -12 -12 -12 -12 *
    phrase 1 * -11 -11 -11 -11 -11 -11 -11 -11 -11 -11 *
    phrase 1 * -10 -10 -10 -10 -10 -10 -10 -10 -10 -10 *
    phrase 1 * -9 -9 -9 -9 -9 -9 -9 -9 -9 -9 *
    phrase 1 * -8 -8 -8 -8 -8 -8 -8 -8 -8 -8 *
    phrase 1 * -7 -7 -7 -7 -7 -7 -7 -7 -7 -7 *
    phrase 1 * -6 -6 -6 -6 -6 -6 -6 -6 -6 -6 *
    phrase 1 * -5 -5 -5 -5 -5 -5 -5 -5 -5 -5 *
    phrase 1 * -4 -4 -4 -4 -4 -4 -4 -4 -4 -4 *
    phrase 1 * -3 -3 -3 -3 -3 -3 -3 -3 -3 -3 *
    phrase 1 * -2 -2 -2 -2 -2 -2 -2 -2 -2 -2 *
    phrase 1 * -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 *
    phrase 1 * +1 +1 +1 +1 +1 +1 +1 +1 +1 +1 *
    phrase 1 * +2 +2 +2 +2 +2 +2 +2 +2 +2 +2 *
    phrase 1 * +3 +3 +3 +3 +3 +3 +3 +3 +3 +3 *
    phrase 1 * +4 +4 +4 +4 +4 +4 +4 +4 +4 +4 *
    phrase 1 * +5 +5 +5 +5 +5 +5 +5 +5 +5 +5 *
    phrase 1 * +6 +6 +6 +6 +6 +6 +6 +6 +6 +6 *
    phrase 1 * +7 +7 +7 +7 +7 +7 +7 +7 +7 +7 *
    phrase 1 * +8 +8 +8 +8 +8 +8 +8 +8 +8 +8 *
    phrase 1 * +9 +9 +9 +9 +9 +9 +9 +9 +9 +9 *
    phrase 1 * +10 +10 +10 +10 +10 +10 +10 +10 +10 +10 *
    phrase 1 * +11 +11 +11 +11 +11 +11 +11 +11 +11 +11 *
    phrase 1 * +12 +12 +12 +12 +12 +12 +12 +12 +12 +12 *
    phrase 1 * +13 +13 +13 +13 +13 +13 +13 +13 +13 +13 *
    phrase 1 * +14 +14 +14 +14 +14 +14 +14 +14 +14 +14 *
    phrase 1 * +15 +15 +15 +15 +15 +15 +15 +15 +15 +15 *
    phrase 1 * +16 +16 +16 +16 +16 +16 +16 +16 +16 +16 *
    phrase 1 * +17 +17 +17 +17 +17 +17 +17 +17 +17 +17 *
    phrase 1 * +18 +18 +18 +18 +18 +18 +18 +18 +18 +18 *
    phrase 1 * +19 +19 +19 +19 +19 +19 +19 +19 +19 +19 *
    phrase 1 * +20 +20 +20 +20 +20 +20 +20 +20 +20 +20 *
    phrase 1 * +21 +21 +21 +21 +21 +21 +21 +21 +21 +21 *
    phrase 1 * +22 +22 +22 +22 +22 +22 +22 +22 +22 +22 *
    phrase 1 * +23 +23 +23 +23 +23 +23 +23 +23 +23 +23 *
    phrase 1 * +24 +24 +24 +24 +24 +24 +24 +24 +24 +24 *
    phrase 1 * +25 +25 +25 +25 +25 +25 +25 +25 +25 +25 *
    phrase 1 * +26 +26 +26 +26 +26 +26 +26 +26 +26 +26 *
    phrase 1 * +27 +27 +27 +27 +27 +27 +27 +27 +27 +27 *
    phrase 1 * +28 +28 +28 +28 +28 +28 +28 +28 +28 +28 *
    phrase 1 * +29 +29 +29 +29 +29 +29 +29 +29 +29 +29 *
    phrase 1 * +30 +30 +30 +30 +30 +30 +30 +30 +30 +30 *
    phrase 1 * +31 +31 +31 +31 +31 +31 +31 +31 +31 +31 *
    phrase 1 * +32 +32 +32 +32 +32 +32 +32 +32 +32 +32 *
    phrase 1 * +33 +33 +33 +33 +33 +33 +33 +33 +33 +33 *
    phrase 1 * +34 +34 +34 +34 +34 +34 +34 +34 +34 +34 *
    phrase 1 * +35 +35 +35 +35 +35 +35 +35 +35 +35 +35 *
    phrase 1 * +36 +36 +36 +36 +36 +36 +36 +36 +36 +36 *
    phrase 1 * +37 +37 +37 +37 +37 +37 +37 +37 +37 +37 *
    phrase 1 * +38 +38 +38 +38 +38 +38 +38 +38 +38 +38 *
    phrase 1 * +39 +39 +39 +39 +39 +39 +39 +39 +39 +39 *
    phrase 1 * +40 +40 +40 +40 +40 +40 +40 +40 +40 +40 *
    phrase 1 * +41 +41 +41 +41 +41 +41 +41 +41 +41 +41 *
    phrase 1 * +42 +42 +42 +42 +42 +42 +42 +42 +42 +42 *
    phrase 1 * +43 +43 +43 +43 +43 +43 +43 +43 +43 +43 *
    phrase 1 * +44 +44 +44 +44 +44 +44 +44 +44 +44 +44 *
    phrase 1 * +45 +45 +45 +45 +45 +45 +45 +45 +45 +45 *
    phrase 1 * +46 +46 +46 +46 +46 +46 +46 +46 +46 +46 *
    phrase 1 * +47 +47 +47 +47 +47 +47 +47 +47 +47 +47 *
    phrase 1 * +48 +48 +48 +48 +48 +48 +48 +48 +48 +48 *
    phrase 1 * +49 +49 +49 +49 +49 +49 +49 +49 +49 +49 *
    phrase 1 * +50 +50 +50 +50 +50 +50 +50 +50 +50 +50 *
    phrase 1 * +51 +51 +51 +51 +51 +51 +51 +51 +51 +51 *
    phrase 1 * +52 +52 +52 +52 +52 +52 +52 +52 +52 +52 *
    phrase 1 * +53 +53 +53 +53 +53 +53 +53 +53 +53 +53 *
    phrase 1 * +54 +54 +54 +54 +54 +54 +54 +54 +54 +54 *
    phrase 1 * +55 +55 +55 +55 +55 +55 +55 +55 +55 +55 *
    phrase 1 * +56 +56 +56 +56 +56 +56 +56 +56 +56 +56 *
    phrase 1 * +57 +57 +57 +57 +57 +57 +57 +57 +57 +57 *
    phrase 1 * +58 +58 +58 +58 +58 +58 +58 +58 +58 +58 *
    phrase 1 * +59 +59 +59 +59 +59 +59 +59 +59 +59 +59 *
    phrase 1 * +60 +60 +60 +60 +60 +60 +60 +60 +60 +60 *
    phrase 1 * +61 +61 +61 +61 +61 +61 +61 +61 +61 +61 *
    phrase 1 * +62 +62 +62 +62 +62 +62 +62 +62 +62 +62 *
    phrase 1 * +63 +63 +63 +63 +63 +63 +63 +63 +63 +63 *
    phrase 1 * +64 +64 +64 +64 +64 +64 +64 +64 +64 +64 *
  end
  rule three-words-cycle 0.03
    phrase 1 * * * =1 =2 =3 =1 =2 =3 =1 =2 =3
  end
  rule repeated-32-bits 0.03
    entropy 1 GHIJKLMNGHIJKLMNGHIJKLMNGHIJKLMN
  end
  rule three-bytes 0.02
    entropy 1 ????00??000000000000000000000000
    entropy 1 ????0000??0000000000000000000000
    entropy 1 ????000000??00000000000000000000
    entropy 1 ????00000000??000000000000000000
    entropy 1 ????0000000000??0000000000000000
    entropy 1 ????000000000000??00000000000000
    entropy 1 ????00000000000000??000000000000
    entropy 1 ????0000000000000000??0000000000
    entropy 1 ????000000000000000000??00000000
    entropy 1 ????00000000000000000000??000000
    entropy 1 ????0000000000000000000000??0000
    entropy 1 ????000000000000000000000000??00
    entropy 1 ????00000000000000000000000000??
    entropy 1 ??00????000000000000000000000000
    entropy 1 ??00??00??0000000000000000000000
    entropy 1 ??00??0000??00000000000000000000
    entropy 1 ??00??000000??000000000000000000
    entropy 1 ??00??00000000??0000000000000000
    entropy 1 ??00??0000000000??00000000000000
    entropy 1 ??00??000000000000??000000000000
    entropy 1 ??00??00000000000000??0000000000
    entropy 1 ??00??0000000000000000??00000000
    entropy 1 ??00??000000000000000000??000000
    entropy 1 ??00??00000000000000000000??0000
    entropy 1 ??00??0000000000000000000000??00
    entropy 1 ??00??000000000000000000000000??
    entropy 1 ??0000????0000000000000000000000
    entropy 1 ??0000??00??00000000000000000000
    entropy 1 ??0000??0000??000000000000000000
    entropy 1 ??0000??000000??0000000000000000
    entropy 1 ??0000??00000000??00000000000000
    entropy 1 ??0000??0000000000??000000000000
    entropy 1 ??0000??000000000000??0000000000
    entropy 1 ??0000??00000000000000??00000000
    entropy 1 ??0000??0000000000000000??000000
    entropy 1 ??0000??000000000000000000??0000
    entropy 1 ??0000??00000000000000000000??00
    entropy 1 ??0000??0000000000000000000000??
    entropy 1 ??000000????00000000000000000000
    entropy 1 ??000000??00??000000000000000000
    entropy 1 ??000000??0000??0000000000000000
    entropy 1 ??000000??000000??00000000000000
    entropy 1 ??000000??00000000??000000000000
    entropy 1 ??000000??0000000000??0000000000
    entropy 1 ??000000??000000000000??00000000
    entropy 1 ??000000??00000000000000??000000
    entropy 1 ??000000??0000000000000000??0000
    entropy 1 ??000000??000000000000000000??00
    entropy 1 ??000000??00000000000000000000??
    entropy 1 ??00000000????000000000000000000
    entropy 1 ??00000000??00??0000000000000000
    entropy 1 ??00000000??0000??00000000000000
    entropy 1 ??00000000??000000??000000000000
    entropy 1 ??00000000??00000000??0000000000
    entropy 1 ??00000000??0000000000??00000000
    entropy 1 ??00000000??000000000000??000000
    entropy 1 ??00000000??00000000000000??0000
    entropy 1 ??00000000??0000000000000000??00
    entropy 1 ??00000000??000000000000000000??
    entropy 1 ??0000000000????0000000000000000
    entropy 1 ??0000000000??00??00000000000000
    entropy 1 ??0000000000??0000??000000000000
    entropy 1 ??0000000000??000000??0000000000
    entropy 1 ??0000000000??00000000??00000000
    entropy 1 ??0000000000??0000000000??000000
    entropy 1 ??0000000000??000000000000??0000
    entropy 1 ??0000000000??00000000000000??00
    entropy 1 ??0000000000??0000000000000000??
    entropy 1 ??000000000000????00000000000000
    entropy 1 ??000000000000??00??000000000000
    entropy 1 ??000000000000??0000??0000000000
    entropy 1 ??000000000000??000000??00000000
    entropy 1 ??000000000000??00000000??000000
    entropy 1 ??000000000000??0000000000??0000
    entropy 1 ??000000000000??000000000000??00
    entropy 1 ??000000000000??00000000000000??
    entropy 1 ??00000000000000????000000000000
    entropy 1 ??00000000000000??00??0000000000
    entropy 1 ??00000000000000??0000??00000000
    entropy 1 ??00000000000000??000000??000000
    entropy 1 ??00000000000000??00000000??0000
    entropy 1 ??00000000000000??0000000000??00
    entropy 1 ??00000000000000??000000000000??
    entropy 1 ??0000000000000000????0000000000
    entropy 1 ??0000000000000000??00??00000000
    entropy 1 ??0000000000000000??0000??000000
    entropy 1 ??0000000000000000??000000??0000
    entropy 1 ??0000000000000000??00000000??00
    entropy 1 ??0000000000000000??0000000000??
    entropy 1 ??000000000000000000????00000000
    entropy 1 ??000000000000000000??00??000000
    entropy 1 ??000000000000000000??0000??0000
    entropy 1 ??000000000000000000??000000??00
    entropy 1 ??000000000000000000??00000000??
    entropy 1 ??00000000000000000000????000000
    entropy 1 ??00000000000000000000??00??0000
    entropy 1 ??00000000000000000000??0000??00
    entropy 1 ??00000000000000000000??000000??
    entropy 1 ??0000000000000000000000????0000
    entropy 1 ??0000000000000000000000??00??00
    entropy 1 ??0000000000000000000000??0000??
    entropy 1 ??000000000000000000000000????00
    entropy 1 ??000000000000000000000000??00??
    entropy 1 ??00000000000000000000000000????
    entropy 1 00??????000000000000000000000000
    entropy 1 00????00??0000000000000000000000
    entropy 1 00????0000??00000000000000000000
    entropy 1 00????000000??000000000000000000
    entropy 1 00????00000000??0000000000000000
    entropy 1 00????0000000000??00000000000000
    entropy 1 00????000000000000??000000000000
    entropy 1 00????00000000000000??0000000000
    entropy 1 00????0000000000000000??00000000
    entropy 1 00????000000000000000000??000000
    entropy 1 00????00000000000000000000??0000
    entropy 1 00????0000000000000000000000??00
    entropy 1 00????000000000000000000000000??
    entropy 1 00??00????0000000000000000000000
    entropy 1 00??00??00??00000000000000000000
    entropy 1 00??00??0000??000000000000000000
    entropy 1 00??00??000000??0000000000000000
    entropy 1 00??00??00000000??00000000000000
    entropy 1 00??00??0000000000??000000000000
    entropy 1 00??00??000000000000??0000000000
    entropy 1 00??00??00000000000000??00000000
    entropy 1 00??00??0000000000000000??000000
    entropy 1 00??00??000000000000000000??0000
    entropy 1 00??00??00000000000000000000??00
    entropy 1 00??00??0000000000000000000000??
    entropy 1 00??0000????00000000000000000000
    entropy 1 00??0000??00??000000000000000000
    entropy 1 00??0000??0000??0000000000000000
    entropy 1 00??0000??000000??00000000000000
    entropy 1 00??0000??00000000??000000000000
    entropy 1 00??0000??0000000000??0000000000
    entropy 1 00??0000??000000000000??00000000
    entropy 1 00??0000??00000000000000??000000
    entropy 1 00??0000??0000000000000000??0000
    entropy 1 00??0000??000000000000000000??00
    entropy 1 00??0000??00000000000000000000??
    entropy 1 00??000000????000000000000000000
    entropy 1 00??000000??00??0000000000000000
    entropy 1 00??000000??0000??00000000000000
    entropy 1 00??000000??000000??000000000000
    entropy 1 00??000000??00000000??0000000000
    entropy 1 00??000000??0000000000??00000000
    entropy 1 00??000000??000000000000??000000
    entropy 1 00??000000??00000000000000??0000
    entropy 1 00??000000??0000000000000000??00
    entropy 1 00??000000??000000000000000000??
    entropy 1 00??00000000????0000000000000000
    entropy 1 00??00000000??00??00000000000000
    entropy 1 00??00000000??0000??000000000000
    entropy 1 00??00000000??000000??0000000000
    entropy 1 00??00000000??00000000??00000000
    entropy 1 00??00000000??0000000000??000000
    entropy 1 00??00000000??000000000000??0000
    entropy 1 00??00000000??00000000000000??00
    entropy 1 00??00000000??0000000000000000??
    entropy 1 00??0000000000????00000000000000
    entropy 1 00??0000000000??00??000000000000
    entropy 1 00??0000000000??0000??0000000000
    entropy 1 00??0000000000??000000??00000000
    entropy 1 00??0000000000??00000000??000000
    entropy 1 00??0000000000??0000000000??0000
    entropy 1 00??0000000000??000000000000??00
    entropy 1 00??0000000000??00000000000000??
    entropy 1 00??000000000000????000000000000
    entropy 1 00??000000000000??00??0000000000
    entropy 1 00??000000000000??0000??00000000
    entropy 1 00??000000000000??000000??000000
    entropy 1 00??000000000000??00000000??0000
    entropy 1 00??000000000000??0000000000??00
    entropy 1 00??000000000000??000000000000??
    entropy 1 00??00000000000000????0000000000
    entropy 1 00??00000000000000??00??00000000
    entropy 1 00??00000000000000??0000??000000
    entropy 1 00??00000000000000??000000??0000
    entropy 1 00??00000000000000??00000000??00
    entropy 1 00??00000000000000??0000000000??
    entropy 1 00??0000000000000000????00000000
    entropy 1 00??0000000000000000??00??000000
    entropy 1 00??0000000000000000??0000??0000
    entropy 1 00??0000000000000000??000000??00
    entropy 1 00??0000000000000000??00000000??
    entropy 1 00??000000000000000000????000000
    entropy 1 00??000000000000000000??00??0000
    entropy 1 00??000000000000000000??0000??00
    entropy 1 00??000000000000000000??000000??
    entropy 1 00??00000000000000000000????0000
    entropy 1 00??00000000000000000000??00??00
    entropy 1 00??00000000000000000000??0000??
    entropy 1 00??0000000000000000000000????00
    entropy 1 00??0000000000000000000000??00??
    entropy 1 00??000000000000000000000000????
    entropy 1 0000??????0000000000000000000000
    entropy 1 0000????00??00000000000000000000
    entropy 1 0000????0000??000000000000000000
    entropy 1 0000????000000??0000000000000000
    entropy 1 0000????00000000??00000000000000
    entropy 1 0000????0000000000??000000000000
    entropy 1 0000????000000000000??0000000000
    entropy 1 0000????00000000000000??00000000
    entropy 1 0000????0000000000000000??000000
    entropy 1 0000????000000000000000000??0000
    entropy 1 0000????00000000000000000000??00
    entropy 1 0000????0000000000000000000000??
    entropy 1 0000??00????00000000000000000000
    entropy 1 0000??00??00??000000000000000000
    entropy 1 0000??00??0000??0000000000000000
    entropy 1 0000??00??000000??00000000000000
    entropy 1 0000??00??00000000??000000000000
    entropy 1 0000??00??0000000000??0000000000
    entropy 1 0000??00??000000000000??00000000
    entropy 1 0000??00??00000000000000??000000
    entropy 1 0000??00??0000000000000000??0000
    entropy 1 0000??00??000000000000000000??00
    entropy 1 0000??00??00000000000000000000??
    entropy 1 0000??0000????000000000000000000
    entropy 1 0000??0000??00??0000000000000000
    entropy 1 0000??0000??0000??00000000000000
    entropy 1 0000??0000??000000??000000000000
    entropy 1 0000??0000??00000000??0000000000
    entropy 1 0000??0000??0000000000??00000000
    entropy 1 0000??0000??000000000000??000000
    entropy 1 0000??0000??00000000000000??0000
    entropy 1 0000??0000??0000000000000000??00
    entropy 1 0000??0000??000000000000000000??
    entropy 1 0000??000000????0000000000000000
    entropy 1 0000??000000??00??00000000000000
    entropy 1 0000??000000??0000??000000000000
    entropy 1 0000??000000??000000??0000000000
    entropy 1 0000??000000??00000000??00000000
    entropy 1 0000??000000??0000000000??000000
    entropy 1 0000??000000??000000000000??0000
    entropy 1 0000??000000??00000000000000??00
    entropy 1 0000??000000??0000000000000000??
    entropy 1 0000??00000000????00000000000000
    entropy 1 0000??00000000??00??000000000000
    entropy 1 0000??00000000??0000??0000000000
    entropy 1 0000??00000000??000000??00000000
    entropy 1 0000??00000000??00000000??000000
    entropy 1 0000??00000000??0000000000??0000
    entropy 1 0000??00000000??000000000000??00
    entropy 1 0000??00000000??00000000000000??
    entropy 1 0000??0000000000????000000000000
    entropy 1 0000??0000000000??00??0000000000
    entropy 1 0000??0000000000??0000??00000000
    entropy 1 0000??0000000000??000000??000000
    entropy 1 0000??0000000000??00000000??0000
    entropy 1 0000??0000000000??0000000000??00
    entropy 1 0000??0000000000??000000000000??
    entropy 1 0000??000000000000????0000000000
    entropy 1 0000??000000000000??00??00000000
    entropy 1 0000??000000000000??0000??000000
    entropy 1 0000??000000000000??000000??0000
    entropy 1 0000??000000000000??00000000??00
    entropy 1 0000??000000000000??0000000000??
    entropy 1 0000??00000000000000????00000000
    entropy 1 0000??00000000000000??00??000000
    entropy 1 0000??00000000000000??0000??0000
    entropy 1 0000??00000000000000??000000??00
    entropy 1 0000??00000000000000??00000000??
    entropy 1 0000??0000000000000000????000000
    entropy 1 0000??0000000000000000??00??0000
    entropy 1 0000??0000000000000000??0000??00
    entropy 1 0000??0000000000000000??000000??
    entropy 1 0000??000000000000000000????0000
    entropy 1 0000??000000000000000000??00??00
    entropy 1 0000??000000000000000000??0000??
    entropy 1 0000??00000000000000000000????00
    entropy 1 0000??00000000000000000000??00??
    entropy 1 0000??0000000000000000000000????
    entropy 1 000000??????00000000000000000000
    entropy 1 000000????00??000000000000000000
    entropy 1 000000????0000??0000000000000000
    entropy 1 000000????000000??00000000000000
    entropy 1 000000????00000000??000000000000
    entropy 1 000000????0000000000??0000000000
    entropy 1 000000????000000000000??00000000
    entropy 1 000000????00000000000000??000000
    entropy 1 000000????0000000000000000??0000
    entropy 1 000000????000000000000000000??00
    entropy 1 000000????00000000000000000000??
    entropy 1 000000??00????000000000000000000
    entropy 1 000000??00??00??0000000000000000
    entropy 1 000000??00??0000??00000000000000
    entropy 1 000000??00??000000??000000000000
    entropy 1 000000??00??00000000??0000000000
    entropy 1 000000??00??0000000000??00000000
    entropy 1 000000??00??000000000000??000000
    entropy 1 000000??00??00000000000000??0000
    entropy 1 000000??00??0000000000000000??00
    entropy 1 000000??00??000000000000000000??
    entropy 1 000000??0000????0000000000000000
    entropy 1 000000??0000??00??00000000000000
    entropy 1 000000??0000??0000??000000000000
    entropy 1 000000??0000??000000??0000000000
    entropy 1 000000??0000??00000000??00000000
    entropy 1 000000??0000??0000000000??000000
    entropy 1 000000??0000??000000000000??0000
    entropy 1 000000??0000??00000000000000??00
    entropy 1 000000??0000??0000000000000000??
    entropy 1 000000??000000????00000000000000
    entropy 1 000000??000000??00??000000000000
    entropy 1 000000??000000??0000??0000000000
    entropy 1 000000??000000??000000??00000000
    entropy 1 000000??000000??00000000??000000
    entropy 1 000000??000000??0000000000??0000
    entropy 1 000000??000000??000000000000??00
    entropy 1 000000??000000??00000000000000??
    entropy 1 000000??00000000????000000000000
    entropy 1 000000??00000000??00??0000000000
    entropy 1 000000??00000000??0000??00000000
    entropy 1 000000??00000000??000000??000000
    entropy 1 000000??00000000??00000000??0000
    entropy 1 000000??00000000??0000000000??00
    entropy 1 000000??00000000??000000000000??
    entropy 1 000000??0000000000????0000000000
    entropy 1 000000??0000000000??00??00000000
    entropy 1 000000??0000000000??0000??000000
    entropy 1 000000??0000000000??000000??0000
    entropy 1 000000??0000000000??00000000??00
    entropy 1 000000??0000000000??0000000000??
    entropy 1 000000??000000000000????00000000
    entropy 1 000000??000000000000??00??000000
    entropy 1 000000??000000000000??0000??0000
    entropy 1 000000??000000000000??000000??00
    entropy 1 000000??000000000000??00000000??
    entropy 1 000000??00000000000000????000000
    entropy 1 000000??00000000000000??00??0000
    entropy 1 000000??00000000000000??0000??00
    entropy 1 000000??00000000000000??000000??
    entropy 1 000000??0000000000000000????0000
    entropy 1 000000??0000000000000000??00??00
    entropy 1 000000??0000000000000000??0000??
    entropy 1 000000??000000000000000000????00
    entropy 1 000000??000000000000000000??00??
    entropy 1 000000??00000000000000000000????
    entropy 1 00000000??????000000000000000000
    entropy 1 00000000????00??0000000000000000
    entropy 1 00000000????0000??00000000000000
    entropy 1 00000000????000000??000000000000
    entropy 1 00000000????00000000??0000000000
    entropy 1 00000000????0000000000??00000000
    entropy 1 00000000????000000000000??000000
    entropy 1 00000000????00000000000000??0000
    entropy 1 00000000????0000000000000000??00
    entropy 1 00000000????000000000000000000??
    entropy 1 00000000??00????0000000000000000
    entropy 1 00000000??00??00??00000000000000
    entropy 1 00000000??00??0000??000000000000
    entropy 1 00000000??00??000000??0000000000
    entropy 1 00000000??00??00000000??00000000
    entropy 1 00000000??00??0000000000??000000
    entropy 1 00000000??00??000000000000??0000
    entropy 1 00000000??00??00000000000000??00
    entropy 1 00000000??00??0000000000000000??
    entropy 1 00000000??0000????00000000000000
    entropy 1 00000000??0000??00??000000000000
    entropy 1 00000000??0000??0000??0000000000
    entropy 1 00000000??0000??000000??00000000
    entropy 1 00000000??0000??00000000??000000
    entropy 1 00000000??0000??0000000000??0000
    entropy 1 00000000??0000??000000000000??00
    entropy 1 00000000??0000??00000000000000??
    entropy 1 00000000??000000????000000000000
    entropy 1 00000000??000000??00??0000000000
    entropy 1 00000000??000000??0000??00000000
    entropy 1 00000000??000000??000000??000000
    entropy 1 00000000??000000??00000000??0000
    entropy 1 00000000??000000??0000000000??00
    entropy 1 00000000??000000??000000000000??
    entropy 1 00000000??00000000????0000000000
    entropy 1 00000000??00000000??00??00000000
    entropy 1 00000000??00000000??0000??000000
    entropy 1 00000000??00000000??000000??0000
    entropy 1 00000000??00000000??00000000??00
    entropy 1 00000000??00000000??0000000000??
    entropy 1 00000000??0000000000????00000000
    entropy 1 00000000??0000000000??00??000000
    entropy 1 00000000??0000000000??0000??0000
    entropy 1 00000000??0000000000??000000??00
    entropy 1 00000000??0000000000??00000000??
    entropy 1 00000000??000000000000????000000
    entropy 1 00000000??000000000000??00??0000
    entropy 1 00000000??000000000000??0000??00
    entropy 1 00000000??000000000000??000000??
    entropy 1 00000000??00000000000000????0000
    entropy 1 00000000??00000000000000??00??00
    entropy 1 00000000??00000000000000??0000??
    entropy 1 00000000??0000000000000000????00
    entropy 1 00000000??0000000000000000??00??
    entropy 1 00000000??000000000000000000????
    entropy 1 0000000000??????0000000000000000
    entropy 1 0000000000????00??00000000000000
    entropy 1 0000000000????0000??000000000000
    entropy 1 0000000000????000000??0000000000
    entropy 1 0000000000????00000000??00000000
    entropy 1 0000000000????0000000000??000000
    entropy 1 0000000000????000000000000??0000
    entropy 1 0000000000????00000000000000??00
    entropy 1 0000000000????0000000000000000??
    entropy 1 0000000000??00????00000000000000
    entropy 1 0000000000??00??00??000000000000
    entropy 1 0000000000??00??0000??0000000000
    entropy 1 0000000000??00??000000??00000000
    entropy 1 0000000000??00??00000000??000000
    entropy 1 0000000000??00??0000000000??0000
    entropy 1 0000000000??00??000000000000??00
    entropy 1 0000000000??00??00000000000000??
    entropy 1 0000000000??0000????000000000000
    entropy 1 0000000000??0000??00??0000000000
    entropy 1 0000000000??0000??0000??00000000
    entropy 1 0000000000??0000??000000??000000
    entropy 1 0000000000??0000??00000000??0000
    entropy 1 0000000000??0000??0000000000??00
    entropy 1 0000000000??0000??000000000000??
    entropy 1 0000000000??000000????0000000000
    entropy 1 0000000000??000000??00??00000000
    entropy 1 0000000000??000000??0000??000000
    entropy 1 0000000000??000000??000000??0000
    entropy 1 0000000000??000000??00000000??00
    entropy 1 0000000000??000000??0000000000??
    entropy 1 0000000000??00000000????00000000
    entropy 1 0000000000??00000000??00??000000
    entropy 1 0000000000??00000000??0000??0000
    entropy 1 0000000000??00000000??000000??00
    entropy 1 0000000000??00000000??00000000??
    entropy 1 0000000000??0000000000????000000
    entropy 1 0000000000??0000000000??00??0000
    entropy 1 0000000000??0000000000??0000??00
    entropy 1 0000000000??0000000000??000000??
    entropy 1 0000000000??000000000000????0000
    entropy 1 0000000000??000000000000??00??00
    entropy 1 0000000000??000000000000??0000??
    entropy 1 0000000000??00000000000000????00
    entropy 1 0000000000??00000000000000??00??
    entropy 1 0000000000??0000000000000000????
    entropy 1 000000000000??????00000000000000
    entropy 1 000000000000????00??000000000000
    entropy 1 000000000000????0000??0000000000
    entropy 1 000000000000????000000??00000000
    entropy 1 000000000000????00000000??000000
    entropy 1 000000000000????0000000000??0000
    entropy 1 000000000000????000000000000??00
    entropy 1 000000000000????00000000000000??
    entropy 1 000000000000??00????000000000000
    entropy 1 000000000000??00??00??0000000000
    entropy 1 000000000000??00??0000??00000000
    entropy 1 000000000000??00??000000??000000
    entropy 1 000000000000??00??00000000??0000
    entropy 1 000000000000??00??0000000000??00
    entropy 1 000000000000??00??000000000000??
    entropy 1 000000000000??0000????0000000000
    entropy 1 000000000000??0000??00??00000000
    entropy 1 000000000000??0000??0000??000000
    entropy 1 000000000000??0000??000000??0000
    entropy 1 000000000000??0000??00000000??00
    entropy 1 000000000000??0000??0000000000??
    entropy 1 000000000000??000000????00000000
    entropy 1 000000000000??000000??00??000000
    entropy 1 000000000000??000000??0000??0000
    entropy 1 000000000000??000000??000000??00
    entropy 1 000000000000??000000??00000000??
    entropy 1 000000000000??00000000????000000
    entropy 1 000000000000??00000000??00??0000
    entropy 1 000000000000??00000000??0000??00
    entropy 1 000000000000??00000000??000000??
    entropy 1 000000000000??0000000000????0000
    entropy 1 000000000000??0000000000??00??00
    entropy 1 000000000000??0000000000??0000??
    entropy 1 000000000000??000000000000????00
    entropy 1 000000000000??000000000000??00??
    entropy 1 000000000000??00000000000000????
    entropy 1 00000000000000??????000000000000
    entropy 1 00000000000000????00??0000000000
    entropy 1 00000000000000????0000??00000000
    entropy 1 00000000000000????000000??000000
    entropy 1 00000000000000????00000000??0000
    entropy 1 00000000000000????0000000000??00
    entropy 1 00000000000000????000000000000??
    entropy 1 00000000000000??00????0000000000
    entropy 1 00000000000000??00??00??00000000
    entropy 1 00000000000000??00??0000??000000
    entropy 1 00000000000000??00??000000??0000
    entropy 1 00000000000000??00??00000000??00
    entropy 1 00000000000000??00??0000000000??
    entropy 1 00000000000000??0000????00000000
    entropy 1 00000000000000??0000??00??000000
    entropy 1 00000000000000??0000??0000??0000
    entropy 1 00000000000000??0000??000000??00
    entropy 1 00000000000000??0000??00000000??
    entropy 1 00000000000000??000000????000000
    entropy 1 00000000000000??000000??00??0000
    entropy 1 00000000000000??000000??0000??00
    entropy 1 00000000000000??000000??000000??
    entropy 1 00000000000000??00000000????0000
    entropy 1 00000000000000??00000000??00??00
    entropy 1 00000000000000??00000000??0000??
    entropy 1 00000000000000??0000000000????00
    entropy 1 00000000000000??0000000000??00??
    entropy 1 00000000000000??000000000000????
    entropy 1 0000000000000000??????0000000000
    entropy 1 0000000000000000????00??00000000
    entropy 1 0000000000000000????0000??000000
    entropy 1 0000000000000000????000000??0000
    entropy 1 0000000000000000????00000000??00
    entropy 1 0000000000000000????0000000000??
    entropy 1 0000000000000000??00????00000000
    entropy 1 0000000000000000??00??00??000000
    entropy 1 0000000000000000??00??0000??0000
    entropy 1 0000000000000000??00??000000??00
    entropy 1 0000000000000000??00??00000000??
    entropy 1 0000000000000000??0000????000000
    entropy 1 0000000000000000??0000??00??0000
    entropy 1 0000000000000000??0000??0000??00
    entropy 1 0000000000000000??0000??000000??
    entropy 1 0000000000000000??000000????0000
    entropy 1 0000000000000000??000000??00??00
    entropy 1 0000000000000000??000000??0000??
    entropy 1 0000000000000000??00000000????00
    entropy 1 0000000000000000??00000000??00??
    entropy 1 0000000000000000??0000000000????
    entropy 1 000000000000000000??????00000000
    entropy 1 000000000000000000????00??000000
    entropy 1 000000000000000000????0000??0000
    entropy 1 000000000000000000????000000??00
    entropy 1 000000000000000000????00000000??
    entropy 1 000000000000000000??00????000000
    entropy 1 000000000000000000??00??00??0000
    entropy 1 000000000000000000??00??0000??00
    entropy 1 000000000000000000??00??000000??
    entropy 1 000000000000000000??0000????0000
    entropy 1 000000000000000000??0000??00??00
    entropy 1 000000000000000000??0000??0000??
    entropy 1 000000000000000000??000000????00
    entropy 1 000000000000000000??000000??00??
    entropy 1 000000000000000000??00000000????
    entropy 1 00000000000000000000??????000000
    entropy 1 00000000000000000000????00??0000
    entropy 1 00000000000000000000????0000??00
    entropy 1 00000000000000000000????000000??
    entropy 1 00000000000000000000??00????0000
    entropy 1 00000000000000000000??00??00??00
    entropy 1 00000000000000000000??00??0000??
    entropy 1 00000000000000000000??0000????00
    entropy 1 00000000000000000000??0000??00??
    entropy 1 00000000000000000000??000000????
    entropy 1 0000000000000000000000??????0000
    entropy 1 0000000000000000000000????00??00
    entropy 1 0000000000000000000000????0000??
    entropy 1 0000000000000000000000??00????00
    entropy 1 0000000000000000000000??00??00??
    entropy 1 0000000000000000000000??0000????
    entropy 1 000000000000000000000000??????00
    entropy 1 000000000000000000000000????00??
    entropy 1 000000000000000000000000??00????
  end
  rule milk-sad 0.1
    generator 1 mt19937-high 0-4294967295
  end
  rule mersenne-twister 0.05
    generator 2 mt19937-low 0-4294967295
    generator 1 mt19937-words-le 0-4294967295
    generator 1 mt19937-words-be 0-4294967295
  end
  rule python-random 0.06
    generator 2 python-getrandbits8 0-4294967295
    generator 2 python-randbytes 0-4294967295
    generator 1 python-getrandbits-be 0-4294967295
  end
  rule java-msvc 0.04
    generator 1 java-random 0-4294967295
    generator 1 msvc-rand 0-4294967295
  end
  rule hash-of-number 0.05
    generator 2 sha256-decimal 0-999999999
    generator 2 sha256-decimal-nl 0-999999999
    generator 1 md5-decimal 0-999999999
    generator 1 md5-decimal-nl 0-999999999
  end
end
