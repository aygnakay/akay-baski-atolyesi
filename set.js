window.editors.set=function(panel){
/*******************************************************************************
 *                                                                              *
 * Author    :  Angus Johnson                                                   *
 * Version   :  6.4.2                                                           *
 * Date      :  27 February 2017                                                *
 * Website   :  http://www.angusj.com                                           *
 * Copyright :  Angus Johnson 2010-2017                                         *
 *                                                                              *
 * License:                                                                     *
 * Use, modification & distribution is subject to Boost Software License Ver 1. *
 * http://www.boost.org/LICENSE_1_0.txt                                         *
 *                                                                              *
 * Attributions:                                                                *
 * The code in this library is an extension of Bala Vatti's clipping algorithm: *
 * "A generic solution to polygon clipping"                                     *
 * Communications of the ACM, Vol 35, Issue 7 (July 1992) pp 56-63.             *
 * http://portal.acm.org/citation.cfm?id=129906                                 *
 *                                                                              *
 * Computer graphics and geometric modeling: implementation and algorithms      *
 * By Max K. Agoston                                                            *
 * Springer; 1 edition (January 4, 2005)                                        *
 * http://books.google.com/books?q=vatti+clipping+agoston                       *
 *                                                                              *
 * See also:                                                                    *
 * "Polygon Offsetting by Computing Winding Numbers"                            *
 * Paper no. DETC2005-85513 pp. 565-575                                         *
 * ASME 2005 International Design Engineering Technical Conferences             *
 * and Computers and Information in Engineering Conference (IDETC/CIE2005)      *
 * September 24-28, 2005 , Long Beach, California, USA                          *
 * http://www.me.berkeley.edu/~mcmains/pubs/DAC05OffsetPolygon.pdf              *
 *                                                                              *
 *******************************************************************************/
/*******************************************************************************
 *                                                                              *
 * Author    :  Timo                                                            *
 * Version   :  6.4.2.2                                                         *
 * Date      :  8 September 2017                                                 *
 *                                                                              *
 * This is a translation of the C# Clipper library to Javascript.               *
 * Int128 struct of C# is implemented using JSBN of Tom Wu.                     *
 * Because Javascript lacks support for 64-bit integers, the space              *
 * is a little more restricted than in C# version.                              *
 *                                                                              *
 * C# version has support for coordinate space:                                 *
 * +-4611686018427387903 ( sqrt(2^127 -1)/2 )                                   *
 * while Javascript version has support for space:                              *
 * +-4503599627370495 ( sqrt(2^106 -1)/2 )                                      *
 *                                                                              *
 * Tom Wu's JSBN proved to be the fastest big integer library:                  *
 * http://jsperf.com/big-integer-library-test                                   *
 *                                                                              *
 * This class can be made simpler when (if ever) 64-bit integer support comes   *
 * or floating point Clipper is released.                                       *
 *                                                                              *
 *******************************************************************************/
/*******************************************************************************
 *                                                                              *
 * Basic JavaScript BN library - subset useful for RSA encryption.              *
 * http://www-cs-students.stanford.edu/~tjw/jsbn/                               *
 * Copyright (c) 2005  Tom Wu                                                   *
 * All Rights Reserved.                                                         *
 * See "LICENSE" for details:                                                   *
 * http://www-cs-students.stanford.edu/~tjw/jsbn/LICENSE                        *
 *                                                                              *
 *******************************************************************************/
(function ()
{
	"use strict";
	var ClipperLib = {};
	ClipperLib.version = '6.4.2.2';

	//UseLines: Enables open path clipping. Adds a very minor cost to performance.
	ClipperLib.use_lines = true;

	//ClipperLib.use_xyz: adds a Z member to IntPoint. Adds a minor cost to performance.
	ClipperLib.use_xyz = false;

	var isNode = false;
	if (typeof module !== 'undefined' && module.exports)
	{
		module.exports = ClipperLib;
		isNode = true;
	}
	else
	{
		if (typeof define === 'function' && define.amd) {
			define(ClipperLib);
		}
		if (typeof (document) !== "undefined") window.ClipperLib = ClipperLib;
		else self['ClipperLib'] = ClipperLib;
	}
	var navigator_appName;
	if (!isNode)
	{
		var nav = navigator.userAgent.toString().toLowerCase();
		navigator_appName = navigator.appName;
	}
	else
	{
		var nav = "chrome"; // Node.js uses Chrome's V8 engine
		navigator_appName = "Netscape"; // Firefox, Chrome and Safari returns "Netscape", so Node.js should also
	}
	// Browser test to speedup performance critical functions
	var browser = {};

	if (nav.indexOf("chrome") != -1 && nav.indexOf("chromium") == -1) browser.chrome = 1;
	else browser.chrome = 0;
	if (nav.indexOf("chromium") != -1) browser.chromium = 1;
	else browser.chromium = 0;
	if (nav.indexOf("safari") != -1 && nav.indexOf("chrome") == -1 && nav.indexOf("chromium") == -1) browser.safari = 1;
	else browser.safari = 0;
	if (nav.indexOf("firefox") != -1) browser.firefox = 1;
	else browser.firefox = 0;
	if (nav.indexOf("firefox/17") != -1) browser.firefox17 = 1;
	else browser.firefox17 = 0;
	if (nav.indexOf("firefox/15") != -1) browser.firefox15 = 1;
	else browser.firefox15 = 0;
	if (nav.indexOf("firefox/3") != -1) browser.firefox3 = 1;
	else browser.firefox3 = 0;
	if (nav.indexOf("opera") != -1) browser.opera = 1;
	else browser.opera = 0;
	if (nav.indexOf("msie 10") != -1) browser.msie10 = 1;
	else browser.msie10 = 0;
	if (nav.indexOf("msie 9") != -1) browser.msie9 = 1;
	else browser.msie9 = 0;
	if (nav.indexOf("msie 8") != -1) browser.msie8 = 1;
	else browser.msie8 = 0;
	if (nav.indexOf("msie 7") != -1) browser.msie7 = 1;
	else browser.msie7 = 0;
	if (nav.indexOf("msie ") != -1) browser.msie = 1;
	else browser.msie = 0;
	ClipperLib.biginteger_used = null;

	// Copyright (c) 2005  Tom Wu
	// All Rights Reserved.
	// See "LICENSE" for details.
	// Basic JavaScript BN library - subset useful for RSA encryption.
	// Bits per digit
	var dbits;
	// JavaScript engine analysis
	var canary = 0xdeadbeefcafe;
	var j_lm = ((canary & 0xffffff) == 0xefcafe);
	// (public) Constructor
	/**
	* @constructor
	*/
	function BigInteger(a, b, c)
	{
		// This test variable can be removed,
		// but at least for performance tests it is useful piece of knowledge
		// This is the only ClipperLib related variable in BigInteger library
		ClipperLib.biginteger_used = 1;
		if (a != null)
			if ("number" == typeof a && "undefined" == typeof (b)) this.fromInt(a); // faster conversion
			else if ("number" == typeof a) this.fromNumber(a, b, c);
		else if (b == null && "string" != typeof a) this.fromString(a, 256);
		else this.fromString(a, b);
	}
	// return new, unset BigInteger
	function nbi()
	{
		return new BigInteger(null, undefined, undefined);
	}
	// am: Compute w_j += (x*this_i), propagate carries,
	// c is initial carry, returns final carry.
	// c < 3*dvalue, x < 2*dvalue, this_i < dvalue
	// We need to select the fastest one that works in this environment.
	// am1: use a single mult and divide to get the high bits,
	// max digit bits should be 26 because
	// max internal value = 2*dvalue^2-2*dvalue (< 2^53)
	function am1(i, x, w, j, c, n)
	{
		while (--n >= 0)
		{
			var v = x * this[i++] + w[j] + c;
			c = Math.floor(v / 0x4000000);
			w[j++] = v & 0x3ffffff;
		}
		return c;
	}
	// am2 avoids a big mult-and-extract completely.
	// Max digit bits should be <= 30 because we do bitwise ops
	// on values up to 2*hdvalue^2-hdvalue-1 (< 2^31)
	function am2(i, x, w, j, c, n)
	{
		var xl = x & 0x7fff,
			xh = x >> 15;
		while (--n >= 0)
		{
			var l = this[i] & 0x7fff;
			var h = this[i++] >> 15;
			var m = xh * l + h * xl;
			l = xl * l + ((m & 0x7fff) << 15) + w[j] + (c & 0x3fffffff);
			c = (l >>> 30) + (m >>> 15) + xh * h + (c >>> 30);
			w[j++] = l & 0x3fffffff;
		}
		return c;
	}
	// Alternately, set max digit bits to 28 since some
	// browsers slow down when dealing with 32-bit numbers.
	function am3(i, x, w, j, c, n)
	{
		var xl = x & 0x3fff,
			xh = x >> 14;
		while (--n >= 0)
		{
			var l = this[i] & 0x3fff;
			var h = this[i++] >> 14;
			var m = xh * l + h * xl;
			l = xl * l + ((m & 0x3fff) << 14) + w[j] + c;
			c = (l >> 28) + (m >> 14) + xh * h;
			w[j++] = l & 0xfffffff;
		}
		return c;
	}
	if (j_lm && (navigator_appName == "Microsoft Internet Explorer"))
	{
		BigInteger.prototype.am = am2;
		dbits = 30;
	}
	else if (j_lm && (navigator_appName != "Netscape"))
	{
		BigInteger.prototype.am = am1;
		dbits = 26;
	}
	else
	{ // Mozilla/Netscape seems to prefer am3
		BigInteger.prototype.am = am3;
		dbits = 28;
	}
	BigInteger.prototype.DB = dbits;
	BigInteger.prototype.DM = ((1 << dbits) - 1);
	BigInteger.prototype.DV = (1 << dbits);
	var BI_FP = 52;
	BigInteger.prototype.FV = Math.pow(2, BI_FP);
	BigInteger.prototype.F1 = BI_FP - dbits;
	BigInteger.prototype.F2 = 2 * dbits - BI_FP;
	// Digit conversions
	var BI_RM = "0123456789abcdefghijklmnopqrstuvwxyz";
	var BI_RC = new Array();
	var rr, vv;
	rr = "0".charCodeAt(0);
	for (vv = 0; vv <= 9; ++vv) BI_RC[rr++] = vv;
	rr = "a".charCodeAt(0);
	for (vv = 10; vv < 36; ++vv) BI_RC[rr++] = vv;
	rr = "A".charCodeAt(0);
	for (vv = 10; vv < 36; ++vv) BI_RC[rr++] = vv;

	function int2char(n)
	{
		return BI_RM.charAt(n);
	}

	function intAt(s, i)
	{
		var c = BI_RC[s.charCodeAt(i)];
		return (c == null) ? -1 : c;
	}
	// (protected) copy this to r
	function bnpCopyTo(r)
	{
		for (var i = this.t - 1; i >= 0; --i) r[i] = this[i];
		r.t = this.t;
		r.s = this.s;
	}
	// (protected) set from integer value x, -DV <= x < DV
	function bnpFromInt(x)
	{
		this.t = 1;
		this.s = (x < 0) ? -1 : 0;
		if (x > 0) this[0] = x;
		else if (x < -1) this[0] = x + this.DV;
		else this.t = 0;
	}
	// return bigint initialized to value
	function nbv(i)
	{
		var r = nbi();
		r.fromInt(i);
		return r;
	}
	// (protected) set from string and radix
	function bnpFromString(s, b)
	{
		var k;
		if (b == 16) k = 4;
		else if (b == 8) k = 3;
		else if (b == 256) k = 8; // byte array
		else if (b == 2) k = 1;
		else if (b == 32) k = 5;
		else if (b == 4) k = 2;
		else
		{
			this.fromRadix(s, b);
			return;
		}
		this.t = 0;
		this.s = 0;
		var i = s.length,
			mi = false,
			sh = 0;
		while (--i >= 0)
		{
			var x = (k == 8) ? s[i] & 0xff : intAt(s, i);
			if (x < 0)
			{
				if (s.charAt(i) == "-") mi = true;
				continue;
			}
			mi = false;
			if (sh == 0)
				this[this.t++] = x;
			else if (sh + k > this.DB)
			{
				this[this.t - 1] |= (x & ((1 << (this.DB - sh)) - 1)) << sh;
				this[this.t++] = (x >> (this.DB - sh));
			}
			else
				this[this.t - 1] |= x << sh;
			sh += k;
			if (sh >= this.DB) sh -= this.DB;
		}
		if (k == 8 && (s[0] & 0x80) != 0)
		{
			this.s = -1;
			if (sh > 0) this[this.t - 1] |= ((1 << (this.DB - sh)) - 1) << sh;
		}
		this.clamp();
		if (mi) BigInteger.ZERO.subTo(this, this);
	}
	// (protected) clamp off excess high words
	function bnpClamp()
	{
		var c = this.s & this.DM;
		while (this.t > 0 && this[this.t - 1] == c) --this.t;
	}
	// (public) return string representation in given radix
	function bnToString(b)
	{
		if (this.s < 0) return "-" + this.negate().toString(b);
		var k;
		if (b == 16) k = 4;
		else if (b == 8) k = 3;
		else if (b == 2) k = 1;
		else if (b == 32) k = 5;
		else if (b == 4) k = 2;
		else return this.toRadix(b);
		var km = (1 << k) - 1,
			d, m = false,
			r = "",
			i = this.t;
		var p = this.DB - (i * this.DB) % k;
		if (i-- > 0)
		{
			if (p < this.DB && (d = this[i] >> p) > 0)
			{
				m = true;
				r = int2char(d);
			}
			while (i >= 0)
			{
				if (p < k)
				{
					d = (this[i] & ((1 << p) - 1)) << (k - p);
					d |= this[--i] >> (p += this.DB - k);
				}
				else
				{
					d = (this[i] >> (p -= k)) & km;
					if (p <= 0)
					{
						p += this.DB;
						--i;
					}
				}
				if (d > 0) m = true;
				if (m) r += int2char(d);
			}
		}
		return m ? r : "0";
	}
	// (public) -this
	function bnNegate()
	{
		var r = nbi();
		BigInteger.ZERO.subTo(this, r);
		return r;
	}
	// (public) |this|
	function bnAbs()
	{
		return (this.s < 0) ? this.negate() : this;
	}
	// (public) return + if this > a, - if this < a, 0 if equal
	function bnCompareTo(a)
	{
		var r = this.s - a.s;
		if (r != 0) return r;
		var i = this.t;
		r = i - a.t;
		if (r != 0) return (this.s < 0) ? -r : r;
		while (--i >= 0)
			if ((r = this[i] - a[i]) != 0) return r;
		return 0;
	}
	// returns bit length of the integer x
	function nbits(x)
	{
		var r = 1,
			t;
		if ((t = x >>> 16) != 0)
		{
			x = t;
			r += 16;
		}
		if ((t = x >> 8) != 0)
		{
			x = t;
			r += 8;
		}
		if ((t = x >> 4) != 0)
		{
			x = t;
			r += 4;
		}
		if ((t = x >> 2) != 0)
		{
			x = t;
			r += 2;
		}
		if ((t = x >> 1) != 0)
		{
			x = t;
			r += 1;
		}
		return r;
	}
	// (public) return the number of bits in "this"
	function bnBitLength()
	{
		if (this.t <= 0) return 0;
		return this.DB * (this.t - 1) + nbits(this[this.t - 1] ^ (this.s & this.DM));
	}
	// (protected) r = this << n*DB
	function bnpDLShiftTo(n, r)
	{
		var i;
		for (i = this.t - 1; i >= 0; --i) r[i + n] = this[i];
		for (i = n - 1; i >= 0; --i) r[i] = 0;
		r.t = this.t + n;
		r.s = this.s;
	}
	// (protected) r = this >> n*DB
	function bnpDRShiftTo(n, r)
	{
		for (var i = n; i < this.t; ++i) r[i - n] = this[i];
		r.t = Math.max(this.t - n, 0);
		r.s = this.s;
	}
	// (protected) r = this << n
	function bnpLShiftTo(n, r)
	{
		var bs = n % this.DB;
		var cbs = this.DB - bs;
		var bm = (1 << cbs) - 1;
		var ds = Math.floor(n / this.DB),
			c = (this.s << bs) & this.DM,
			i;
		for (i = this.t - 1; i >= 0; --i)
		{
			r[i + ds + 1] = (this[i] >> cbs) | c;
			c = (this[i] & bm) << bs;
		}
		for (i = ds - 1; i >= 0; --i) r[i] = 0;
		r[ds] = c;
		r.t = this.t + ds + 1;
		r.s = this.s;
		r.clamp();
	}
	// (protected) r = this >> n
	function bnpRShiftTo(n, r)
	{
		r.s = this.s;
		var ds = Math.floor(n / this.DB);
		if (ds >= this.t)
		{
			r.t = 0;
			return;
		}
		var bs = n % this.DB;
		var cbs = this.DB - bs;
		var bm = (1 << bs) - 1;
		r[0] = this[ds] >> bs;
		for (var i = ds + 1; i < this.t; ++i)
		{
			r[i - ds - 1] |= (this[i] & bm) << cbs;
			r[i - ds] = this[i] >> bs;
		}
		if (bs > 0) r[this.t - ds - 1] |= (this.s & bm) << cbs;
		r.t = this.t - ds;
		r.clamp();
	}
	// (protected) r = this - a
	function bnpSubTo(a, r)
	{
		var i = 0,
			c = 0,
			m = Math.min(a.t, this.t);
		while (i < m)
		{
			c += this[i] - a[i];
			r[i++] = c & this.DM;
			c >>= this.DB;
		}
		if (a.t < this.t)
		{
			c -= a.s;
			while (i < this.t)
			{
				c += this[i];
				r[i++] = c & this.DM;
				c >>= this.DB;
			}
			c += this.s;
		}
		else
		{
			c += this.s;
			while (i < a.t)
			{
				c -= a[i];
				r[i++] = c & this.DM;
				c >>= this.DB;
			}
			c -= a.s;
		}
		r.s = (c < 0) ? -1 : 0;
		if (c < -1) r[i++] = this.DV + c;
		else if (c > 0) r[i++] = c;
		r.t = i;
		r.clamp();
	}
	// (protected) r = this * a, r != this,a (HAC 14.12)
	// "this" should be the larger one if appropriate.
	function bnpMultiplyTo(a, r)
	{
		var x = this.abs(),
			y = a.abs();
		var i = x.t;
		r.t = i + y.t;
		while (--i >= 0) r[i] = 0;
		for (i = 0; i < y.t; ++i) r[i + x.t] = x.am(0, y[i], r, i, 0, x.t);
		r.s = 0;
		r.clamp();
		if (this.s != a.s) BigInteger.ZERO.subTo(r, r);
	}
	// (protected) r = this^2, r != this (HAC 14.16)
	function bnpSquareTo(r)
	{
		var x = this.abs();
		var i = r.t = 2 * x.t;
		while (--i >= 0) r[i] = 0;
		for (i = 0; i < x.t - 1; ++i)
		{
			var c = x.am(i, x[i], r, 2 * i, 0, 1);
			if ((r[i + x.t] += x.am(i + 1, 2 * x[i], r, 2 * i + 1, c, x.t - i - 1)) >= x.DV)
			{
				r[i + x.t] -= x.DV;
				r[i + x.t + 1] = 1;
			}
		}
		if (r.t > 0) r[r.t - 1] += x.am(i, x[i], r, 2 * i, 0, 1);
		r.s = 0;
		r.clamp();
	}
	// (protected) divide this by m, quotient and remainder to q, r (HAC 14.20)
	// r != q, this != m.  q or r may be null.
	function bnpDivRemTo(m, q, r)
	{
		var pm = m.abs();
		if (pm.t <= 0) return;
		var pt = this.abs();
		if (pt.t < pm.t)
		{
			if (q != null) q.fromInt(0);
			if (r != null) this.copyTo(r);
			return;
		}
		if (r == null) r = nbi();
		var y = nbi(),
			ts = this.s,
			ms = m.s;
		var nsh = this.DB - nbits(pm[pm.t - 1]); // normalize modulus
		if (nsh > 0)
		{
			pm.lShiftTo(nsh, y);
			pt.lShiftTo(nsh, r);
		}
		else
		{
			pm.copyTo(y);
			pt.copyTo(r);
		}
		var ys = y.t;
		var y0 = y[ys - 1];
		if (y0 == 0) return;
		var yt = y0 * (1 << this.F1) + ((ys > 1) ? y[ys - 2] >> this.F2 : 0);
		var d1 = this.FV / yt,
			d2 = (1 << this.F1) / yt,
			e = 1 << this.F2;
		var i = r.t,
			j = i - ys,
			t = (q == null) ? nbi() : q;
		y.dlShiftTo(j, t);
		if (r.compareTo(t) >= 0)
		{
			r[r.t++] = 1;
			r.subTo(t, r);
		}
		BigInteger.ONE.dlShiftTo(ys, t);
		t.subTo(y, y); // "negative" y so we can replace sub with am later
		while (y.t < ys) y[y.t++] = 0;
		while (--j >= 0)
		{
			// Estimate quotient digit
			var qd = (r[--i] == y0) ? this.DM : Math.floor(r[i] * d1 + (r[i - 1] + e) * d2);
			if ((r[i] += y.am(0, qd, r, j, 0, ys)) < qd)
			{ // Try it out
				y.dlShiftTo(j, t);
				r.subTo(t, r);
				while (r[i] < --qd) r.subTo(t, r);
			}
		}
		if (q != null)
		{
			r.drShiftTo(ys, q);
			if (ts != ms) BigInteger.ZERO.subTo(q, q);
		}
		r.t = ys;
		r.clamp();
		if (nsh > 0) r.rShiftTo(nsh, r); // Denormalize remainder
		if (ts < 0) BigInteger.ZERO.subTo(r, r);
	}
	// (public) this mod a
	function bnMod(a)
	{
		var r = nbi();
		this.abs().divRemTo(a, null, r);
		if (this.s < 0 && r.compareTo(BigInteger.ZERO) > 0) a.subTo(r, r);
		return r;
	}
	// Modular reduction using "classic" algorithm
	/**
	* @constructor
	*/
	function Classic(m)
	{
		this.m = m;
	}

	function cConvert(x)
	{
		if (x.s < 0 || x.compareTo(this.m) >= 0) return x.mod(this.m);
		else return x;
	}

	function cRevert(x)
	{
		return x;
	}

	function cReduce(x)
	{
		x.divRemTo(this.m, null, x);
	}

	function cMulTo(x, y, r)
	{
		x.multiplyTo(y, r);
		this.reduce(r);
	}

	function cSqrTo(x, r)
	{
		x.squareTo(r);
		this.reduce(r);
	}
	Classic.prototype.convert = cConvert;
	Classic.prototype.revert = cRevert;
	Classic.prototype.reduce = cReduce;
	Classic.prototype.mulTo = cMulTo;
	Classic.prototype.sqrTo = cSqrTo;
	// (protected) return "-1/this % 2^DB"; useful for Mont. reduction
	// justification:
	//         xy == 1 (mod m)
	//         xy =  1+km
	//   xy(2-xy) = (1+km)(1-km)
	// x[y(2-xy)] = 1-k^2m^2
	// x[y(2-xy)] == 1 (mod m^2)
	// if y is 1/x mod m, then y(2-xy) is 1/x mod m^2
	// should reduce x and y(2-xy) by m^2 at each step to keep size bounded.
	// JS multiply "overflows" differently from C/C++, so care is needed here.
	function bnpInvDigit()
	{
		if (this.t < 1) return 0;
		var x = this[0];
		if ((x & 1) == 0) return 0;
		var y = x & 3; // y == 1/x mod 2^2
		y = (y * (2 - (x & 0xf) * y)) & 0xf; // y == 1/x mod 2^4
		y = (y * (2 - (x & 0xff) * y)) & 0xff; // y == 1/x mod 2^8
		y = (y * (2 - (((x & 0xffff) * y) & 0xffff))) & 0xffff; // y == 1/x mod 2^16
		// last step - calculate inverse mod DV directly;
		// assumes 16 < DB <= 32 and assumes ability to handle 48-bit ints
		y = (y * (2 - x * y % this.DV)) % this.DV; // y == 1/x mod 2^dbits
		// we really want the negative inverse, and -DV < y < DV
		return (y > 0) ? this.DV - y : -y;
	}
	// Montgomery reduction
	/**
	* @constructor
	*/
	function Montgomery(m)
	{
		this.m = m;
		this.mp = m.invDigit();
		this.mpl = this.mp & 0x7fff;
		this.mph = this.mp >> 15;
		this.um = (1 << (m.DB - 15)) - 1;
		this.mt2 = 2 * m.t;
	}
	// xR mod m
	function montConvert(x)
	{
		var r = nbi();
		x.abs().dlShiftTo(this.m.t, r);
		r.divRemTo(this.m, null, r);
		if (x.s < 0 && r.compareTo(BigInteger.ZERO) > 0) this.m.subTo(r, r);
		return r;
	}
	// x/R mod m
	function montRevert(x)
	{
		var r = nbi();
		x.copyTo(r);
		this.reduce(r);
		return r;
	}
	// x = x/R mod m (HAC 14.32)
	function montReduce(x)
	{
		while (x.t <= this.mt2) // pad x so am has enough room later
			x[x.t++] = 0;
		for (var i = 0; i < this.m.t; ++i)
		{
			// faster way of calculating u0 = x[i]*mp mod DV
			var j = x[i] & 0x7fff;
			var u0 = (j * this.mpl + (((j * this.mph + (x[i] >> 15) * this.mpl) & this.um) << 15)) & x.DM;
			// use am to combine the multiply-shift-add into one call
			j = i + this.m.t;
			x[j] += this.m.am(0, u0, x, i, 0, this.m.t);
			// propagate carry
			while (x[j] >= x.DV)
			{
				x[j] -= x.DV;
				x[++j]++;
			}
		}
		x.clamp();
		x.drShiftTo(this.m.t, x);
		if (x.compareTo(this.m) >= 0) x.subTo(this.m, x);
	}
	// r = "x^2/R mod m"; x != r
	function montSqrTo(x, r)
	{
		x.squareTo(r);
		this.reduce(r);
	}
	// r = "xy/R mod m"; x,y != r
	function montMulTo(x, y, r)
	{
		x.multiplyTo(y, r);
		this.reduce(r);
	}
	Montgomery.prototype.convert = montConvert;
	Montgomery.prototype.revert = montRevert;
	Montgomery.prototype.reduce = montReduce;
	Montgomery.prototype.mulTo = montMulTo;
	Montgomery.prototype.sqrTo = montSqrTo;
	// (protected) true iff this is even
	function bnpIsEven()
	{
		return ((this.t > 0) ? (this[0] & 1) : this.s) == 0;
	}
	// (protected) this^e, e < 2^32, doing sqr and mul with "r" (HAC 14.79)
	function bnpExp(e, z)
	{
		if (e > 0xffffffff || e < 1) return BigInteger.ONE;
		var r = nbi(),
			r2 = nbi(),
			g = z.convert(this),
			i = nbits(e) - 1;
		g.copyTo(r);
		while (--i >= 0)
		{
			z.sqrTo(r, r2);
			if ((e & (1 << i)) > 0) z.mulTo(r2, g, r);
			else
			{
				var t = r;
				r = r2;
				r2 = t;
			}
		}
		return z.revert(r);
	}
	// (public) this^e % m, 0 <= e < 2^32
	function bnModPowInt(e, m)
	{
		var z;
		if (e < 256 || m.isEven()) z = new Classic(m);
		else z = new Montgomery(m);
		return this.exp(e, z);
	}
	// protected
	BigInteger.prototype.copyTo = bnpCopyTo;
	BigInteger.prototype.fromInt = bnpFromInt;
	BigInteger.prototype.fromString = bnpFromString;
	BigInteger.prototype.clamp = bnpClamp;
	BigInteger.prototype.dlShiftTo = bnpDLShiftTo;
	BigInteger.prototype.drShiftTo = bnpDRShiftTo;
	BigInteger.prototype.lShiftTo = bnpLShiftTo;
	BigInteger.prototype.rShiftTo = bnpRShiftTo;
	BigInteger.prototype.subTo = bnpSubTo;
	BigInteger.prototype.multiplyTo = bnpMultiplyTo;
	BigInteger.prototype.squareTo = bnpSquareTo;
	BigInteger.prototype.divRemTo = bnpDivRemTo;
	BigInteger.prototype.invDigit = bnpInvDigit;
	BigInteger.prototype.isEven = bnpIsEven;
	BigInteger.prototype.exp = bnpExp;
	// public
	BigInteger.prototype.toString = bnToString;
	BigInteger.prototype.negate = bnNegate;
	BigInteger.prototype.abs = bnAbs;
	BigInteger.prototype.compareTo = bnCompareTo;
	BigInteger.prototype.bitLength = bnBitLength;
	BigInteger.prototype.mod = bnMod;
	BigInteger.prototype.modPowInt = bnModPowInt;
	// "constants"
	BigInteger.ZERO = nbv(0);
	BigInteger.ONE = nbv(1);
	// Copyright (c) 2005-2009  Tom Wu
	// All Rights Reserved.
	// See "LICENSE" for details.
	// Extended JavaScript BN functions, required for RSA private ops.
	// Version 1.1: new BigInteger("0", 10) returns "proper" zero
	// Version 1.2: square() API, isProbablePrime fix
	// (public)
	function bnClone()
	{
		var r = nbi();
		this.copyTo(r);
		return r;
	}
	// (public) return value as integer
	function bnIntValue()
	{
		if (this.s < 0)
		{
			if (this.t == 1) return this[0] - this.DV;
			else if (this.t == 0) return -1;
		}
		else if (this.t == 1) return this[0];
		else if (this.t == 0) return 0;
		// assumes 16 < DB < 32
		return ((this[1] & ((1 << (32 - this.DB)) - 1)) << this.DB) | this[0];
	}
	// (public) return value as byte
	function bnByteValue()
	{
		return (this.t == 0) ? this.s : (this[0] << 24) >> 24;
	}
	// (public) return value as short (assumes DB>=16)
	function bnShortValue()
	{
		return (this.t == 0) ? this.s : (this[0] << 16) >> 16;
	}
	// (protected) return x s.t. r^x < DV
	function bnpChunkSize(r)
	{
		return Math.floor(Math.LN2 * this.DB / Math.log(r));
	}
	// (public) 0 if this == 0, 1 if this > 0
	function bnSigNum()
	{
		if (this.s < 0) return -1;
		else if (this.t <= 0 || (this.t == 1 && this[0] <= 0)) return 0;
		else return 1;
	}
	// (protected) convert to radix string
	function bnpToRadix(b)
	{
		if (b == null) b = 10;
		if (this.signum() == 0 || b < 2 || b > 36) return "0";
		var cs = this.chunkSize(b);
		var a = Math.pow(b, cs);
		var d = nbv(a),
			y = nbi(),
			z = nbi(),
			r = "";
		this.divRemTo(d, y, z);
		while (y.signum() > 0)
		{
			r = (a + z.intValue()).toString(b).substr(1) + r;
			y.divRemTo(d, y, z);
		}
		return z.intValue().toString(b) + r;
	}
	// (protected) convert from radix string
	function bnpFromRadix(s, b)
	{
		this.fromInt(0);
		if (b == null) b = 10;
		var cs = this.chunkSize(b);
		var d = Math.pow(b, cs),
			mi = false,
			j = 0,
			w = 0;
		for (var i = 0; i < s.length; ++i)
		{
			var x = intAt(s, i);
			if (x < 0)
			{
				if (s.charAt(i) == "-" && this.signum() == 0) mi = true;
				continue;
			}
			w = b * w + x;
			if (++j >= cs)
			{
				this.dMultiply(d);
				this.dAddOffset(w, 0);
				j = 0;
				w = 0;
			}
		}
		if (j > 0)
		{
			this.dMultiply(Math.pow(b, j));
			this.dAddOffset(w, 0);
		}
		if (mi) BigInteger.ZERO.subTo(this, this);
	}
	// (protected) alternate constructor
	function bnpFromNumber(a, b, c)
	{
		if ("number" == typeof b)
		{
			// new BigInteger(int,int,RNG)
			if (a < 2) this.fromInt(1);
			else
			{
				this.fromNumber(a, c);
				if (!this.testBit(a - 1)) // force MSB set
					this.bitwiseTo(BigInteger.ONE.shiftLeft(a - 1), op_or, this);
				if (this.isEven()) this.dAddOffset(1, 0); // force odd
				while (!this.isProbablePrime(b))
				{
					this.dAddOffset(2, 0);
					if (this.bitLength() > a) this.subTo(BigInteger.ONE.shiftLeft(a - 1), this);
				}
			}
		}
		else
		{
			// new BigInteger(int,RNG)
			var x = new Array(),
				t = a & 7;
			x.length = (a >> 3) + 1;
			b.nextBytes(x);
			if (t > 0) x[0] &= ((1 << t) - 1);
			else x[0] = 0;
			this.fromString(x, 256);
		}
	}
	// (public) convert to bigendian byte array
	function bnToByteArray()
	{
		var i = this.t,
			r = new Array();
		r[0] = this.s;
		var p = this.DB - (i * this.DB) % 8,
			d, k = 0;
		if (i-- > 0)
		{
			if (p < this.DB && (d = this[i] >> p) != (this.s & this.DM) >> p)
				r[k++] = d | (this.s << (this.DB - p));
			while (i >= 0)
			{
				if (p < 8)
				{
					d = (this[i] & ((1 << p) - 1)) << (8 - p);
					d |= this[--i] >> (p += this.DB - 8);
				}
				else
				{
					d = (this[i] >> (p -= 8)) & 0xff;
					if (p <= 0)
					{
						p += this.DB;
						--i;
					}
				}
				if ((d & 0x80) != 0) d |= -256;
				if (k == 0 && (this.s & 0x80) != (d & 0x80)) ++k;
				if (k > 0 || d != this.s) r[k++] = d;
			}
		}
		return r;
	}

	function bnEquals(a)
	{
		return (this.compareTo(a) == 0);
	}

	function bnMin(a)
	{
		return (this.compareTo(a) < 0) ? this : a;
	}

	function bnMax(a)
	{
		return (this.compareTo(a) > 0) ? this : a;
	}
	// (protected) r = this op a (bitwise)
	function bnpBitwiseTo(a, op, r)
	{
		var i, f, m = Math.min(a.t, this.t);
		for (i = 0; i < m; ++i) r[i] = op(this[i], a[i]);
		if (a.t < this.t)
		{
			f = a.s & this.DM;
			for (i = m; i < this.t; ++i) r[i] = op(this[i], f);
			r.t = this.t;
		}
		else
		{
			f = this.s & this.DM;
			for (i = m; i < a.t; ++i) r[i] = op(f, a[i]);
			r.t = a.t;
		}
		r.s = op(this.s, a.s);
		r.clamp();
	}
	// (public) this & a
	function op_and(x, y)
	{
		return x & y;
	}

	function bnAnd(a)
	{
		var r = nbi();
		this.bitwiseTo(a, op_and, r);
		return r;
	}
	// (public) this | a
	function op_or(x, y)
	{
		return x | y;
	}

	function bnOr(a)
	{
		var r = nbi();
		this.bitwiseTo(a, op_or, r);
		return r;
	}
	// (public) this ^ a
	function op_xor(x, y)
	{
		return x ^ y;
	}

	function bnXor(a)
	{
		var r = nbi();
		this.bitwiseTo(a, op_xor, r);
		return r;
	}
	// (public) this & ~a
	function op_andnot(x, y)
	{
		return x & ~y;
	}

	function bnAndNot(a)
	{
		var r = nbi();
		this.bitwiseTo(a, op_andnot, r);
		return r;
	}
	// (public) ~this
	function bnNot()
	{
		var r = nbi();
		for (var i = 0; i < this.t; ++i) r[i] = this.DM & ~this[i];
		r.t = this.t;
		r.s = ~this.s;
		return r;
	}
	// (public) this << n
	function bnShiftLeft(n)
	{
		var r = nbi();
		if (n < 0) this.rShiftTo(-n, r);
		else this.lShiftTo(n, r);
		return r;
	}
	// (public) this >> n
	function bnShiftRight(n)
	{
		var r = nbi();
		if (n < 0) this.lShiftTo(-n, r);
		else this.rShiftTo(n, r);
		return r;
	}
	// return index of lowest 1-bit in x, x < 2^31
	function lbit(x)
	{
		if (x == 0) return -1;
		var r = 0;
		if ((x & 0xffff) == 0)
		{
			x >>= 16;
			r += 16;
		}
		if ((x & 0xff) == 0)
		{
			x >>= 8;
			r += 8;
		}
		if ((x & 0xf) == 0)
		{
			x >>= 4;
			r += 4;
		}
		if ((x & 3) == 0)
		{
			x >>= 2;
			r += 2;
		}
		if ((x & 1) == 0) ++r;
		return r;
	}
	// (public) returns index of lowest 1-bit (or -1 if none)
	function bnGetLowestSetBit()
	{
		for (var i = 0; i < this.t; ++i)
			if (this[i] != 0) return i * this.DB + lbit(this[i]);
		if (this.s < 0) return this.t * this.DB;
		return -1;
	}
	// return number of 1 bits in x
	function cbit(x)
	{
		var r = 0;
		while (x != 0)
		{
			x &= x - 1;
			++r;
		}
		return r;
	}
	// (public) return number of set bits
	function bnBitCount()
	{
		var r = 0,
			x = this.s & this.DM;
		for (var i = 0; i < this.t; ++i) r += cbit(this[i] ^ x);
		return r;
	}
	// (public) true iff nth bit is set
	function bnTestBit(n)
	{
		var j = Math.floor(n / this.DB);
		if (j >= this.t) return (this.s != 0);
		return ((this[j] & (1 << (n % this.DB))) != 0);
	}
	// (protected) this op (1<<n)
	function bnpChangeBit(n, op)
	{
		var r = BigInteger.ONE.shiftLeft(n);
		this.bitwiseTo(r, op, r);
		return r;
	}
	// (public) this | (1<<n)
	function bnSetBit(n)
	{
		return this.changeBit(n, op_or);
	}
	// (public) this & ~(1<<n)
	function bnClearBit(n)
	{
		return this.changeBit(n, op_andnot);
	}
	// (public) this ^ (1<<n)
	function bnFlipBit(n)
	{
		return this.changeBit(n, op_xor);
	}
	// (protected) r = this + a
	function bnpAddTo(a, r)
	{
		var i = 0,
			c = 0,
			m = Math.min(a.t, this.t);
		while (i < m)
		{
			c += this[i] + a[i];
			r[i++] = c & this.DM;
			c >>= this.DB;
		}
		if (a.t < this.t)
		{
			c += a.s;
			while (i < this.t)
			{
				c += this[i];
				r[i++] = c & this.DM;
				c >>= this.DB;
			}
			c += this.s;
		}
		else
		{
			c += this.s;
			while (i < a.t)
			{
				c += a[i];
				r[i++] = c & this.DM;
				c >>= this.DB;
			}
			c += a.s;
		}
		r.s = (c < 0) ? -1 : 0;
		if (c > 0) r[i++] = c;
		else if (c < -1) r[i++] = this.DV + c;
		r.t = i;
		r.clamp();
	}
	// (public) this + a
	function bnAdd(a)
	{
		var r = nbi();
		this.addTo(a, r);
		return r;
	}
	// (public) this - a
	function bnSubtract(a)
	{
		var r = nbi();
		this.subTo(a, r);
		return r;
	}
	// (public) this * a
	function bnMultiply(a)
	{
		var r = nbi();
		this.multiplyTo(a, r);
		return r;
	}
	// (public) this^2
	function bnSquare()
	{
		var r = nbi();
		this.squareTo(r);
		return r;
	}
	// (public) this / a
	function bnDivide(a)
	{
		var r = nbi();
		this.divRemTo(a, r, null);
		return r;
	}
	// (public) this % a
	function bnRemainder(a)
	{
		var r = nbi();
		this.divRemTo(a, null, r);
		return r;
	}
	// (public) [this/a,this%a]
	function bnDivideAndRemainder(a)
	{
		var q = nbi(),
			r = nbi();
		this.divRemTo(a, q, r);
		return new Array(q, r);
	}
	// (protected) this *= n, this >= 0, 1 < n < DV
	function bnpDMultiply(n)
	{
		this[this.t] = this.am(0, n - 1, this, 0, 0, this.t);
		++this.t;
		this.clamp();
	}
	// (protected) this += n << w words, this >= 0
	function bnpDAddOffset(n, w)
	{
		if (n == 0) return;
		while (this.t <= w) this[this.t++] = 0;
		this[w] += n;
		while (this[w] >= this.DV)
		{
			this[w] -= this.DV;
			if (++w >= this.t) this[this.t++] = 0;
			++this[w];
		}
	}
	// A "null" reducer
	/**
	* @constructor
	*/
	function NullExp()
	{}

	function nNop(x)
	{
		return x;
	}

	function nMulTo(x, y, r)
	{
		x.multiplyTo(y, r);
	}

	function nSqrTo(x, r)
	{
		x.squareTo(r);
	}
	NullExp.prototype.convert = nNop;
	NullExp.prototype.revert = nNop;
	NullExp.prototype.mulTo = nMulTo;
	NullExp.prototype.sqrTo = nSqrTo;
	// (public) this^e
	function bnPow(e)
	{
		return this.exp(e, new NullExp());
	}
	// (protected) r = lower n words of "this * a", a.t <= n
	// "this" should be the larger one if appropriate.
	function bnpMultiplyLowerTo(a, n, r)
	{
		var i = Math.min(this.t + a.t, n);
		r.s = 0; // assumes a,this >= 0
		r.t = i;
		while (i > 0) r[--i] = 0;
		var j;
		for (j = r.t - this.t; i < j; ++i) r[i + this.t] = this.am(0, a[i], r, i, 0, this.t);
		for (j = Math.min(a.t, n); i < j; ++i) this.am(0, a[i], r, i, 0, n - i);
		r.clamp();
	}
	// (protected) r = "this * a" without lower n words, n > 0
	// "this" should be the larger one if appropriate.
	function bnpMultiplyUpperTo(a, n, r)
	{
		--n;
		var i = r.t = this.t + a.t - n;
		r.s = 0; // assumes a,this >= 0
		while (--i >= 0) r[i] = 0;
		for (i = Math.max(n - this.t, 0); i < a.t; ++i)
			r[this.t + i - n] = this.am(n - i, a[i], r, 0, 0, this.t + i - n);
		r.clamp();
		r.drShiftTo(1, r);
	}
	// Barrett modular reduction
	/**
	* @constructor
	*/
	function Barrett(m)
	{
		// setup Barrett
		this.r2 = nbi();
		this.q3 = nbi();
		BigInteger.ONE.dlShiftTo(2 * m.t, this.r2);
		this.mu = this.r2.divide(m);
		this.m = m;
	}

	function barrettConvert(x)
	{
		if (x.s < 0 || x.t > 2 * this.m.t) return x.mod(this.m);
		else if (x.compareTo(this.m) < 0) return x;
		else
		{
			var r = nbi();
			x.copyTo(r);
			this.reduce(r);
			return r;
		}
	}

	function barrettRevert(x)
	{
		return x;
	}
	// x = x mod m (HAC 14.42)
	function barrettReduce(x)
	{
		x.drShiftTo(this.m.t - 1, this.r2);
		if (x.t > this.m.t + 1)
		{
			x.t = this.m.t + 1;
			x.clamp();
		}
		this.mu.multiplyUpperTo(this.r2, this.m.t + 1, this.q3);
		this.m.multiplyLowerTo(this.q3, this.m.t + 1, this.r2);
		while (x.compareTo(this.r2) < 0) x.dAddOffset(1, this.m.t + 1);
		x.subTo(this.r2, x);
		while (x.compareTo(this.m) >= 0) x.subTo(this.m, x);
	}
	// r = x^2 mod m; x != r
	function barrettSqrTo(x, r)
	{
		x.squareTo(r);
		this.reduce(r);
	}
	// r = x*y mod m; x,y != r
	function barrettMulTo(x, y, r)
	{
		x.multiplyTo(y, r);
		this.reduce(r);
	}
	Barrett.prototype.convert = barrettConvert;
	Barrett.prototype.revert = barrettRevert;
	Barrett.prototype.reduce = barrettReduce;
	Barrett.prototype.mulTo = barrettMulTo;
	Barrett.prototype.sqrTo = barrettSqrTo;
	// (public) this^e % m (HAC 14.85)
	function bnModPow(e, m)
	{
		var i = e.bitLength(),
			k, r = nbv(1),
			z;
		if (i <= 0) return r;
		else if (i < 18) k = 1;
		else if (i < 48) k = 3;
		else if (i < 144) k = 4;
		else if (i < 768) k = 5;
		else k = 6;
		if (i < 8)
			z = new Classic(m);
		else if (m.isEven())
			z = new Barrett(m);
		else
			z = new Montgomery(m);
		// precomputation
		var g = new Array(),
			n = 3,
			k1 = k - 1,
			km = (1 << k) - 1;
		g[1] = z.convert(this);
		if (k > 1)
		{
			var g2 = nbi();
			z.sqrTo(g[1], g2);
			while (n <= km)
			{
				g[n] = nbi();
				z.mulTo(g2, g[n - 2], g[n]);
				n += 2;
			}
		}
		var j = e.t - 1,
			w, is1 = true,
			r2 = nbi(),
			t;
		i = nbits(e[j]) - 1;
		while (j >= 0)
		{
			if (i >= k1) w = (e[j] >> (i - k1)) & km;
			else
			{
				w = (e[j] & ((1 << (i + 1)) - 1)) << (k1 - i);
				if (j > 0) w |= e[j - 1] >> (this.DB + i - k1);
			}
			n = k;
			while ((w & 1) == 0)
			{
				w >>= 1;
				--n;
			}
			if ((i -= n) < 0)
			{
				i += this.DB;
				--j;
			}
			if (is1)
			{ // ret == 1, don't bother squaring or multiplying it
				g[w].copyTo(r);
				is1 = false;
			}
			else
			{
				while (n > 1)
				{
					z.sqrTo(r, r2);
					z.sqrTo(r2, r);
					n -= 2;
				}
				if (n > 0) z.sqrTo(r, r2);
				else
				{
					t = r;
					r = r2;
					r2 = t;
				}
				z.mulTo(r2, g[w], r);
			}
			while (j >= 0 && (e[j] & (1 << i)) == 0)
			{
				z.sqrTo(r, r2);
				t = r;
				r = r2;
				r2 = t;
				if (--i < 0)
				{
					i = this.DB - 1;
					--j;
				}
			}
		}
		return z.revert(r);
	}
	// (public) gcd(this,a) (HAC 14.54)
	function bnGCD(a)
	{
		var x = (this.s < 0) ? this.negate() : this.clone();
		var y = (a.s < 0) ? a.negate() : a.clone();
		if (x.compareTo(y) < 0)
		{
			var t = x;
			x = y;
			y = t;
		}
		var i = x.getLowestSetBit(),
			g = y.getLowestSetBit();
		if (g < 0) return x;
		if (i < g) g = i;
		if (g > 0)
		{
			x.rShiftTo(g, x);
			y.rShiftTo(g, y);
		}
		while (x.signum() > 0)
		{
			if ((i = x.getLowestSetBit()) > 0) x.rShiftTo(i, x);
			if ((i = y.getLowestSetBit()) > 0) y.rShiftTo(i, y);
			if (x.compareTo(y) >= 0)
			{
				x.subTo(y, x);
				x.rShiftTo(1, x);
			}
			else
			{
				y.subTo(x, y);
				y.rShiftTo(1, y);
			}
		}
		if (g > 0) y.lShiftTo(g, y);
		return y;
	}
	// (protected) this % n, n < 2^26
	function bnpModInt(n)
	{
		if (n <= 0) return 0;
		var d = this.DV % n,
			r = (this.s < 0) ? n - 1 : 0;
		if (this.t > 0)
			if (d == 0) r = this[0] % n;
			else
				for (var i = this.t - 1; i >= 0; --i) r = (d * r + this[i]) % n;
		return r;
	}
	// (public) 1/this % m (HAC 14.61)
	function bnModInverse(m)
	{
		var ac = m.isEven();
		if ((this.isEven() && ac) || m.signum() == 0) return BigInteger.ZERO;
		var u = m.clone(),
			v = this.clone();
		var a = nbv(1),
			b = nbv(0),
			c = nbv(0),
			d = nbv(1);
		while (u.signum() != 0)
		{
			while (u.isEven())
			{
				u.rShiftTo(1, u);
				if (ac)
				{
					if (!a.isEven() || !b.isEven())
					{
						a.addTo(this, a);
						b.subTo(m, b);
					}
					a.rShiftTo(1, a);
				}
				else if (!b.isEven()) b.subTo(m, b);
				b.rShiftTo(1, b);
			}
			while (v.isEven())
			{
				v.rShiftTo(1, v);
				if (ac)
				{
					if (!c.isEven() || !d.isEven())
					{
						c.addTo(this, c);
						d.subTo(m, d);
					}
					c.rShiftTo(1, c);
				}
				else if (!d.isEven()) d.subTo(m, d);
				d.rShiftTo(1, d);
			}
			if (u.compareTo(v) >= 0)
			{
				u.subTo(v, u);
				if (ac) a.subTo(c, a);
				b.subTo(d, b);
			}
			else
			{
				v.subTo(u, v);
				if (ac) c.subTo(a, c);
				d.subTo(b, d);
			}
		}
		if (v.compareTo(BigInteger.ONE) != 0) return BigInteger.ZERO;
		if (d.compareTo(m) >= 0) return d.subtract(m);
		if (d.signum() < 0) d.addTo(m, d);
		else return d;
		if (d.signum() < 0) return d.add(m);
		else return d;
	}
	var lowprimes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997];
	var lplim = (1 << 26) / lowprimes[lowprimes.length - 1];
	// (public) test primality with certainty >= 1-.5^t
	function bnIsProbablePrime(t)
	{
		var i, x = this.abs();
		if (x.t == 1 && x[0] <= lowprimes[lowprimes.length - 1])
		{
			for (i = 0; i < lowprimes.length; ++i)
				if (x[0] == lowprimes[i]) return true;
			return false;
		}
		if (x.isEven()) return false;
		i = 1;
		while (i < lowprimes.length)
		{
			var m = lowprimes[i],
				j = i + 1;
			while (j < lowprimes.length && m < lplim) m *= lowprimes[j++];
			m = x.modInt(m);
			while (i < j)
				if (m % lowprimes[i++] == 0) return false;
		}
		return x.millerRabin(t);
	}
	// (protected) true if probably prime (HAC 4.24, Miller-Rabin)
	function bnpMillerRabin(t)
	{
		var n1 = this.subtract(BigInteger.ONE);
		var k = n1.getLowestSetBit();
		if (k <= 0) return false;
		var r = n1.shiftRight(k);
		t = (t + 1) >> 1;
		if (t > lowprimes.length) t = lowprimes.length;
		var a = nbi();
		for (var i = 0; i < t; ++i)
		{
			//Pick bases at random, instead of starting at 2
			a.fromInt(lowprimes[Math.floor(Math.random() * lowprimes.length)]);
			var y = a.modPow(r, this);
			if (y.compareTo(BigInteger.ONE) != 0 && y.compareTo(n1) != 0)
			{
				var j = 1;
				while (j++ < k && y.compareTo(n1) != 0)
				{
					y = y.modPowInt(2, this);
					if (y.compareTo(BigInteger.ONE) == 0) return false;
				}
				if (y.compareTo(n1) != 0) return false;
			}
		}
		return true;
	}
	// protected
	BigInteger.prototype.chunkSize = bnpChunkSize;
	BigInteger.prototype.toRadix = bnpToRadix;
	BigInteger.prototype.fromRadix = bnpFromRadix;
	BigInteger.prototype.fromNumber = bnpFromNumber;
	BigInteger.prototype.bitwiseTo = bnpBitwiseTo;
	BigInteger.prototype.changeBit = bnpChangeBit;
	BigInteger.prototype.addTo = bnpAddTo;
	BigInteger.prototype.dMultiply = bnpDMultiply;
	BigInteger.prototype.dAddOffset = bnpDAddOffset;
	BigInteger.prototype.multiplyLowerTo = bnpMultiplyLowerTo;
	BigInteger.prototype.multiplyUpperTo = bnpMultiplyUpperTo;
	BigInteger.prototype.modInt = bnpModInt;
	BigInteger.prototype.millerRabin = bnpMillerRabin;
	// public
	BigInteger.prototype.clone = bnClone;
	BigInteger.prototype.intValue = bnIntValue;
	BigInteger.prototype.byteValue = bnByteValue;
	BigInteger.prototype.shortValue = bnShortValue;
	BigInteger.prototype.signum = bnSigNum;
	BigInteger.prototype.toByteArray = bnToByteArray;
	BigInteger.prototype.equals = bnEquals;
	BigInteger.prototype.min = bnMin;
	BigInteger.prototype.max = bnMax;
	BigInteger.prototype.and = bnAnd;
	BigInteger.prototype.or = bnOr;
	BigInteger.prototype.xor = bnXor;
	BigInteger.prototype.andNot = bnAndNot;
	BigInteger.prototype.not = bnNot;
	BigInteger.prototype.shiftLeft = bnShiftLeft;
	BigInteger.prototype.shiftRight = bnShiftRight;
	BigInteger.prototype.getLowestSetBit = bnGetLowestSetBit;
	BigInteger.prototype.bitCount = bnBitCount;
	BigInteger.prototype.testBit = bnTestBit;
	BigInteger.prototype.setBit = bnSetBit;
	BigInteger.prototype.clearBit = bnClearBit;
	BigInteger.prototype.flipBit = bnFlipBit;
	BigInteger.prototype.add = bnAdd;
	BigInteger.prototype.subtract = bnSubtract;
	BigInteger.prototype.multiply = bnMultiply;
	BigInteger.prototype.divide = bnDivide;
	BigInteger.prototype.remainder = bnRemainder;
	BigInteger.prototype.divideAndRemainder = bnDivideAndRemainder;
	BigInteger.prototype.modPow = bnModPow;
	BigInteger.prototype.modInverse = bnModInverse;
	BigInteger.prototype.pow = bnPow;
	BigInteger.prototype.gcd = bnGCD;
	BigInteger.prototype.isProbablePrime = bnIsProbablePrime;
	// JSBN-specific extension
	BigInteger.prototype.square = bnSquare;
	var Int128 = BigInteger;
	// BigInteger interfaces not implemented in jsbn:
	// BigInteger(int signum, byte[] magnitude)
	// double doubleValue()
	// float floatValue()
	// int hashCode()
	// long longValue()
	// static BigInteger valueOf(long val)
	// Helper functions to make BigInteger functions callable with two parameters
	// as in original C# Clipper
	Int128.prototype.IsNegative = function ()
	{
		if (this.compareTo(Int128.ZERO) == -1) return true;
		else return false;
	};

	Int128.op_Equality = function (val1, val2)
	{
		if (val1.compareTo(val2) == 0) return true;
		else return false;
	};

	Int128.op_Inequality = function (val1, val2)
	{
		if (val1.compareTo(val2) != 0) return true;
		else return false;
	};

	Int128.op_GreaterThan = function (val1, val2)
	{
		if (val1.compareTo(val2) > 0) return true;
		else return false;
	};

	Int128.op_LessThan = function (val1, val2)
	{
		if (val1.compareTo(val2) < 0) return true;
		else return false;
	};

	Int128.op_Addition = function (lhs, rhs)
	{
		return new Int128(lhs, undefined, undefined).add(new Int128(rhs, undefined, undefined));
	};

	Int128.op_Subtraction = function (lhs, rhs)
	{
		return new Int128(lhs, undefined, undefined).subtract(new Int128(rhs, undefined, undefined));
	};

	Int128.Int128Mul = function (lhs, rhs)
	{
		return new Int128(lhs, undefined, undefined).multiply(new Int128(rhs, undefined, undefined));
	};

	Int128.op_Division = function (lhs, rhs)
	{
		return lhs.divide(rhs);
	};

	Int128.prototype.ToDouble = function ()
	{
		return parseFloat(this.toString()); // This could be something faster
	};

	// end of Int128 section
	/*
	// Uncomment the following two lines if you want to use Int128 outside ClipperLib
	if (typeof(document) !== "undefined") window.Int128 = Int128;
	else self.Int128 = Int128;
	*/

	// ---------------------------------------------

	// Here starts the actual Clipper library:
	// Helper function to support Inheritance in Javascript
	var Inherit = function (ce, ce2)
	{
		var p;
		if (typeof (Object.getOwnPropertyNames) === 'undefined')
		{
			for (p in ce2.prototype)
				if (typeof (ce.prototype[p]) === 'undefined' || ce.prototype[p] === Object.prototype[p]) ce.prototype[p] = ce2.prototype[p];
			for (p in ce2)
				if (typeof (ce[p]) === 'undefined') ce[p] = ce2[p];
			ce.$baseCtor = ce2;
		}
		else
		{
			var props = Object.getOwnPropertyNames(ce2.prototype);
			for (var i = 0; i < props.length; i++)
				if (typeof (Object.getOwnPropertyDescriptor(ce.prototype, props[i])) === 'undefined') Object.defineProperty(ce.prototype, props[i], Object.getOwnPropertyDescriptor(ce2.prototype, props[i]));
			for (p in ce2)
				if (typeof (ce[p]) === 'undefined') ce[p] = ce2[p];
			ce.$baseCtor = ce2;
		}
	};

	/**
	* @constructor
	*/
	ClipperLib.Path = function ()
	{
		return [];
	};

	ClipperLib.Path.prototype.push = Array.prototype.push;

	/**
	* @constructor
	*/
	ClipperLib.Paths = function ()
	{
		return []; // Was previously [[]], but caused problems when pushed
	};

	ClipperLib.Paths.prototype.push = Array.prototype.push;

	// Preserves the calling way of original C# Clipper
	// Is essential due to compatibility, because DoublePoint is public class in original C# version
	/**
	* @constructor
	*/
	ClipperLib.DoublePoint = function ()
	{
		var a = arguments;
		this.X = 0;
		this.Y = 0;
		// public DoublePoint(DoublePoint dp)
		// public DoublePoint(IntPoint ip)
		if (a.length === 1)
		{
			this.X = a[0].X;
			this.Y = a[0].Y;
		}
		else if (a.length === 2)
		{
			this.X = a[0];
			this.Y = a[1];
		}
	}; // This is internal faster function when called without arguments
	/**
	* @constructor
	*/
	ClipperLib.DoublePoint0 = function ()
	{
		this.X = 0;
		this.Y = 0;
	};

	ClipperLib.DoublePoint0.prototype = ClipperLib.DoublePoint.prototype;

	// This is internal faster function when called with 1 argument (dp or ip)
	/**
	* @constructor
	*/
	ClipperLib.DoublePoint1 = function (dp)
	{
		this.X = dp.X;
		this.Y = dp.Y;
	};

	ClipperLib.DoublePoint1.prototype = ClipperLib.DoublePoint.prototype;

	// This is internal faster function when called with 2 arguments (x and y)
	/**
	* @constructor
	*/
	ClipperLib.DoublePoint2 = function (x, y)
	{
		this.X = x;
		this.Y = y;
	};

	ClipperLib.DoublePoint2.prototype = ClipperLib.DoublePoint.prototype;

	// PolyTree & PolyNode start
	/**
	* @suppress {missingProperties}
	*/
	ClipperLib.PolyNode = function ()
	{
		this.m_Parent = null;
		this.m_polygon = new ClipperLib.Path();
		this.m_Index = 0;
		this.m_jointype = 0;
		this.m_endtype = 0;
		this.m_Childs = [];
		this.IsOpen = false;
	};

	ClipperLib.PolyNode.prototype.IsHoleNode = function ()
	{
		var result = true;
		var node = this.m_Parent;
		while (node !== null)
		{
			result = !result;
			node = node.m_Parent;
		}
		return result;
	};

	ClipperLib.PolyNode.prototype.ChildCount = function ()
	{
		return this.m_Childs.length;
	};

	ClipperLib.PolyNode.prototype.Contour = function ()
	{
		return this.m_polygon;
	};

	ClipperLib.PolyNode.prototype.AddChild = function (Child)
	{
		var cnt = this.m_Childs.length;
		this.m_Childs.push(Child);
		Child.m_Parent = this;
		Child.m_Index = cnt;
	};

	ClipperLib.PolyNode.prototype.GetNext = function ()
	{
		if (this.m_Childs.length > 0)
			return this.m_Childs[0];
		else
			return this.GetNextSiblingUp();
	};

	ClipperLib.PolyNode.prototype.GetNextSiblingUp = function ()
	{
		if (this.m_Parent === null)
			return null;
		else if (this.m_Index === this.m_Parent.m_Childs.length - 1)
			return this.m_Parent.GetNextSiblingUp();
		else
			return this.m_Parent.m_Childs[this.m_Index + 1];
	};

	ClipperLib.PolyNode.prototype.Childs = function ()
	{
		return this.m_Childs;
	};

	ClipperLib.PolyNode.prototype.Parent = function ()
	{
		return this.m_Parent;
	};

	ClipperLib.PolyNode.prototype.IsHole = function ()
	{
		return this.IsHoleNode();
	};

	// PolyTree : PolyNode
	/**
	 * @suppress {missingProperties}
	 * @constructor
	 */
	ClipperLib.PolyTree = function ()
	{
		this.m_AllPolys = [];
		ClipperLib.PolyNode.call(this);
	};

	ClipperLib.PolyTree.prototype.Clear = function ()
	{
		for (var i = 0, ilen = this.m_AllPolys.length; i < ilen; i++)
			this.m_AllPolys[i] = null;
		this.m_AllPolys.length = 0;
		this.m_Childs.length = 0;
	};

	ClipperLib.PolyTree.prototype.GetFirst = function ()
	{
		if (this.m_Childs.length > 0)
			return this.m_Childs[0];
		else
			return null;
	};

	ClipperLib.PolyTree.prototype.Total = function ()
	{
		var result = this.m_AllPolys.length;
		//with negative offsets, ignore the hidden outer polygon ...
		if (result > 0 && this.m_Childs[0] !== this.m_AllPolys[0]) result--;
		return result;
	};

	Inherit(ClipperLib.PolyTree, ClipperLib.PolyNode);

	// PolyTree & PolyNode end

	ClipperLib.Math_Abs_Int64 = ClipperLib.Math_Abs_Int32 = ClipperLib.Math_Abs_Double = function (a)
	{
		return Math.abs(a);
	};

	ClipperLib.Math_Max_Int32_Int32 = function (a, b)
	{
		return Math.max(a, b);
	};

	/*
	-----------------------------------
	cast_32 speedtest: http://jsperf.com/truncate-float-to-integer/2
	-----------------------------------
	*/
	if (browser.msie || browser.opera || browser.safari) ClipperLib.Cast_Int32 = function (a)
	{
		return a | 0;
	};

	else ClipperLib.Cast_Int32 = function (a)
	{ // eg. browser.chrome || browser.chromium || browser.firefox
		return ~~a;
	};

	/*
	--------------------------
	cast_64 speedtests: http://jsperf.com/truncate-float-to-integer
	Chrome: bitwise_not_floor
	Firefox17: toInteger (typeof test)
	IE9: bitwise_or_floor
	IE7 and IE8: to_parseint
	Chromium: to_floor_or_ceil
	Firefox3: to_floor_or_ceil
	Firefox15: to_floor_or_ceil
	Opera: to_floor_or_ceil
	Safari: to_floor_or_ceil
	--------------------------
	*/
	if (typeof Number.toInteger === "undefined")
		Number.toInteger = null;

	if (browser.chrome) ClipperLib.Cast_Int64 = function (a)
	{
		if (a < -2147483648 || a > 2147483647)
			return a < 0 ? Math.ceil(a) : Math.floor(a);
		else return ~~a;
	};

	else if (browser.firefox && typeof (Number.toInteger) === "function") ClipperLib.Cast_Int64 = function (a)
	{
		return Number.toInteger(a);
	};

	else if (browser.msie7 || browser.msie8) ClipperLib.Cast_Int64 = function (a)
	{
		return parseInt(a, 10);
	};

	else if (browser.msie) ClipperLib.Cast_Int64 = function (a)
	{
		if (a < -2147483648 || a > 2147483647)
			return a < 0 ? Math.ceil(a) : Math.floor(a);
		return a | 0;
	};

	// eg. browser.chromium || browser.firefox || browser.opera || browser.safari
	else ClipperLib.Cast_Int64 = function (a)
	{
		return a < 0 ? Math.ceil(a) : Math.floor(a);
	};

	ClipperLib.Clear = function (a)
	{
		a.length = 0;
	};

	//ClipperLib.MaxSteps = 64; // How many steps at maximum in arc in BuildArc() function
	ClipperLib.PI = 3.141592653589793;
	ClipperLib.PI2 = 2 * 3.141592653589793;
	/**
	* @constructor
	*/
	ClipperLib.IntPoint = function ()
	{
		var a = arguments,
			alen = a.length;
		this.X = 0;
		this.Y = 0;
		if (ClipperLib.use_xyz)
		{
			this.Z = 0;
			if (alen === 3) // public IntPoint(cInt x, cInt y, cInt z = 0)
			{
				this.X = a[0];
				this.Y = a[1];
				this.Z = a[2];
			}
			else if (alen === 2) // public IntPoint(cInt x, cInt y)
			{
				this.X = a[0];
				this.Y = a[1];
				this.Z = 0;
			}
			else if (alen === 1)
			{
				if (a[0] instanceof ClipperLib.DoublePoint) // public IntPoint(DoublePoint dp)
				{
					var dp = a[0];
					this.X = ClipperLib.Clipper.Round(dp.X);
					this.Y = ClipperLib.Clipper.Round(dp.Y);
					this.Z = 0;
				}
				else // public IntPoint(IntPoint pt)
				{
					var pt = a[0];
					if (typeof (pt.Z) === "undefined") pt.Z = 0;
					this.X = pt.X;
					this.Y = pt.Y;
					this.Z = pt.Z;
				}
			}
			else // public IntPoint()
			{
				this.X = 0;
				this.Y = 0;
				this.Z = 0;
			}
		}
		else // if (!ClipperLib.use_xyz)
		{
			if (alen === 2) // public IntPoint(cInt X, cInt Y)
			{
				this.X = a[0];
				this.Y = a[1];
			}
			else if (alen === 1)
			{
				if (a[0] instanceof ClipperLib.DoublePoint) // public IntPoint(DoublePoint dp)
				{
					var dp = a[0];
					this.X = ClipperLib.Clipper.Round(dp.X);
					this.Y = ClipperLib.Clipper.Round(dp.Y);
				}
				else // public IntPoint(IntPoint pt)
				{
					var pt = a[0];
					this.X = pt.X;
					this.Y = pt.Y;
				}
			}
			else // public IntPoint(IntPoint pt)
			{
				this.X = 0;
				this.Y = 0;
			}
		}
	};

	ClipperLib.IntPoint.op_Equality = function (a, b)
	{
		//return a == b;
		return a.X === b.X && a.Y === b.Y;
	};

	ClipperLib.IntPoint.op_Inequality = function (a, b)
	{
		//return a !== b;
		return a.X !== b.X || a.Y !== b.Y;
	};

	/*
  ClipperLib.IntPoint.prototype.Equals = function (obj)
  {
	if (obj === null)
		return false;
	if (obj instanceof ClipperLib.IntPoint)
	{
		var a = Cast(obj, ClipperLib.IntPoint);
		return (this.X == a.X) && (this.Y == a.Y);
	}
	else
		return false;
  };

	*/

	/**
	* @constructor
	*/
	ClipperLib.IntPoint0 = function ()
	{
		this.X = 0;
		this.Y = 0;
		if (ClipperLib.use_xyz)
			this.Z = 0;
	};

	ClipperLib.IntPoint0.prototype = ClipperLib.IntPoint.prototype;

	/**
	* @constructor
	*/
	ClipperLib.IntPoint1 = function (pt)
	{
		this.X = pt.X;
		this.Y = pt.Y;
		if (ClipperLib.use_xyz)
		{
			if (typeof pt.Z === "undefined") this.Z = 0;
			else this.Z = pt.Z;
		}
	};

	ClipperLib.IntPoint1.prototype = ClipperLib.IntPoint.prototype;

	/**
	* @constructor
	*/
	ClipperLib.IntPoint1dp = function (dp)
	{
		this.X = ClipperLib.Clipper.Round(dp.X);
		this.Y = ClipperLib.Clipper.Round(dp.Y);
		if (ClipperLib.use_xyz)
			this.Z = 0;
	};

	ClipperLib.IntPoint1dp.prototype = ClipperLib.IntPoint.prototype;

	/**
	* @constructor
	*/
	ClipperLib.IntPoint2 = function (x, y, z)
	{
		this.X = x;
		this.Y = y;
		if (ClipperLib.use_xyz)
		{
			if (typeof z === "undefined") this.Z = 0;
			else this.Z = z;
		}
	};

	ClipperLib.IntPoint2.prototype = ClipperLib.IntPoint.prototype;

	/**
	* @constructor
	*/
	ClipperLib.IntRect = function ()
	{
		var a = arguments,
			alen = a.length;
		if (alen === 4) // function (l, t, r, b)
		{
			this.left = a[0];
			this.top = a[1];
			this.right = a[2];
			this.bottom = a[3];
		}
		else if (alen === 1) // function (ir)
		{
			var ir = a[0];
			this.left = ir.left;
			this.top = ir.top;
			this.right = ir.right;
			this.bottom = ir.bottom;
		}
		else // function ()
		{
			this.left = 0;
			this.top = 0;
			this.right = 0;
			this.bottom = 0;
		}
	};

	/**
	* @constructor
	*/
	ClipperLib.IntRect0 = function ()
	{
		this.left = 0;
		this.top = 0;
		this.right = 0;
		this.bottom = 0;
	};

	ClipperLib.IntRect0.prototype = ClipperLib.IntRect.prototype;

	/**
	* @constructor
	*/
	ClipperLib.IntRect1 = function (ir)
	{
		this.left = ir.left;
		this.top = ir.top;
		this.right = ir.right;
		this.bottom = ir.bottom;
	};

	ClipperLib.IntRect1.prototype = ClipperLib.IntRect.prototype;

	/**
	* @constructor
	*/
	ClipperLib.IntRect4 = function (l, t, r, b)
	{
		this.left = l;
		this.top = t;
		this.right = r;
		this.bottom = b;
	};

	ClipperLib.IntRect4.prototype = ClipperLib.IntRect.prototype;

	ClipperLib.ClipType = {
		ctIntersection: 0,
		ctUnion: 1,
		ctDifference: 2,
		ctXor: 3
	};

	ClipperLib.PolyType = {
		ptSubject: 0,
		ptClip: 1
	};

	ClipperLib.PolyFillType = {
		pftEvenOdd: 0,
		pftNonZero: 1,
		pftPositive: 2,
		pftNegative: 3
	};

	ClipperLib.JoinType = {
		jtSquare: 0,
		jtRound: 1,
		jtMiter: 2
	};

	ClipperLib.EndType = {
		etOpenSquare: 0,
		etOpenRound: 1,
		etOpenButt: 2,
		etClosedLine: 3,
		etClosedPolygon: 4
	};

	ClipperLib.EdgeSide = {
		esLeft: 0,
		esRight: 1
	};

	ClipperLib.Direction = {
		dRightToLeft: 0,
		dLeftToRight: 1
	};

	/**
	* @constructor
	*/
	ClipperLib.TEdge = function ()
	{
		this.Bot = new ClipperLib.IntPoint0();
		this.Curr = new ClipperLib.IntPoint0(); //current (updated for every new scanbeam)
		this.Top = new ClipperLib.IntPoint0();
		this.Delta = new ClipperLib.IntPoint0();
		this.Dx = 0;
		this.PolyTyp = ClipperLib.PolyType.ptSubject;
		this.Side = ClipperLib.EdgeSide.esLeft; //side only refers to current side of solution poly
		this.WindDelta = 0; //1 or -1 depending on winding direction
		this.WindCnt = 0;
		this.WindCnt2 = 0; //winding count of the opposite polytype
		this.OutIdx = 0;
		this.Next = null;
		this.Prev = null;
		this.NextInLML = null;
		this.NextInAEL = null;
		this.PrevInAEL = null;
		this.NextInSEL = null;
		this.PrevInSEL = null;
	};

	/**
	* @constructor
	*/
	ClipperLib.IntersectNode = function ()
	{
		this.Edge1 = null;
		this.Edge2 = null;
		this.Pt = new ClipperLib.IntPoint0();
	};

	ClipperLib.MyIntersectNodeSort = function () {};

	ClipperLib.MyIntersectNodeSort.Compare = function (node1, node2)
	{
		var i = node2.Pt.Y - node1.Pt.Y;
		if (i > 0) return 1;
		else if (i < 0) return -1;
		else return 0;
	};

	/**
	* @constructor
	*/
	ClipperLib.LocalMinima = function ()
	{
		this.Y = 0;
		this.LeftBound = null;
		this.RightBound = null;
		this.Next = null;
	};

	/**
	* @constructor
	*/
	ClipperLib.Scanbeam = function ()
	{
		this.Y = 0;
		this.Next = null;
	};

	/**
	* @constructor
	*/
	ClipperLib.Maxima = function ()
	{
		this.X = 0;
		this.Next = null;
		this.Prev = null;
	};

	//OutRec: contains a path in the clipping solution. Edges in the AEL will
	//carry a pointer to an OutRec when they are part of the clipping solution.
	/**
	* @constructor
	*/
	ClipperLib.OutRec = function ()
	{
		this.Idx = 0;
		this.IsHole = false;
		this.IsOpen = false;
		this.FirstLeft = null; //see comments in clipper.pas
		this.Pts = null;
		this.BottomPt = null;
		this.PolyNode = null;
	};

	/**
	* @constructor
	*/
	ClipperLib.OutPt = function ()
	{
		this.Idx = 0;
		this.Pt = new ClipperLib.IntPoint0();
		this.Next = null;
		this.Prev = null;
	};

	/**
	* @constructor
	*/
	ClipperLib.Join = function ()
	{
		this.OutPt1 = null;
		this.OutPt2 = null;
		this.OffPt = new ClipperLib.IntPoint0();
	};

	ClipperLib.ClipperBase = function ()
	{
		this.m_MinimaList = null;
		this.m_CurrentLM = null;
		this.m_edges = new Array();
		this.m_UseFullRange = false;
		this.m_HasOpenPaths = false;
		this.PreserveCollinear = false;
		this.m_Scanbeam = null;
		this.m_PolyOuts = null;
		this.m_ActiveEdges = null;
	};

	// Ranges are in original C# too high for Javascript (in current state 2013 september):
	// protected const double horizontal = -3.4E+38;
	// internal const cInt loRange = 0x3FFFFFFF; // = 1073741823 = sqrt(2^63 -1)/2
	// internal const cInt hiRange = 0x3FFFFFFFFFFFFFFFL; // = 4611686018427387903 = sqrt(2^127 -1)/2
	// So had to adjust them to more suitable for Javascript.
	// If JS some day supports truly 64-bit integers, then these ranges can be as in C#
	// and biginteger library can be more simpler (as then 128bit can be represented as two 64bit numbers)
	ClipperLib.ClipperBase.horizontal = -9007199254740992; //-2^53
	ClipperLib.ClipperBase.Skip = -2;
	ClipperLib.ClipperBase.Unassigned = -1;
	ClipperLib.ClipperBase.tolerance = 1E-20;
	ClipperLib.ClipperBase.loRange = 47453132; // sqrt(2^53 -1)/2
	ClipperLib.ClipperBase.hiRange = 4503599627370495; // sqrt(2^106 -1)/2

	ClipperLib.ClipperBase.near_zero = function (val)
	{
		return (val > -ClipperLib.ClipperBase.tolerance) && (val < ClipperLib.ClipperBase.tolerance);
	};

	ClipperLib.ClipperBase.IsHorizontal = function (e)
	{
		return e.Delta.Y === 0;
	};

	ClipperLib.ClipperBase.prototype.PointIsVertex = function (pt, pp)
	{
		var pp2 = pp;
		do {
			if (ClipperLib.IntPoint.op_Equality(pp2.Pt, pt))
				return true;
			pp2 = pp2.Next;
		}
		while (pp2 !== pp)
		return false;
	};

	ClipperLib.ClipperBase.prototype.PointOnLineSegment = function (pt, linePt1, linePt2, UseFullRange)
	{
		if (UseFullRange)
			return ((pt.X === linePt1.X) && (pt.Y === linePt1.Y)) ||
				((pt.X === linePt2.X) && (pt.Y === linePt2.Y)) ||
				(((pt.X > linePt1.X) === (pt.X < linePt2.X)) &&
					((pt.Y > linePt1.Y) === (pt.Y < linePt2.Y)) &&
					(Int128.op_Equality(Int128.Int128Mul((pt.X - linePt1.X), (linePt2.Y - linePt1.Y)),
						Int128.Int128Mul((linePt2.X - linePt1.X), (pt.Y - linePt1.Y)))));
		else
			return ((pt.X === linePt1.X) && (pt.Y === linePt1.Y)) || ((pt.X === linePt2.X) && (pt.Y === linePt2.Y)) || (((pt.X > linePt1.X) === (pt.X < linePt2.X)) && ((pt.Y > linePt1.Y) === (pt.Y < linePt2.Y)) && ((pt.X - linePt1.X) * (linePt2.Y - linePt1.Y) === (linePt2.X - linePt1.X) * (pt.Y - linePt1.Y)));
	};

	ClipperLib.ClipperBase.prototype.PointOnPolygon = function (pt, pp, UseFullRange)
	{
		var pp2 = pp;
		while (true)
		{
			if (this.PointOnLineSegment(pt, pp2.Pt, pp2.Next.Pt, UseFullRange))
				return true;
			pp2 = pp2.Next;
			if (pp2 === pp)
				break;
		}
		return false;
	};

	ClipperLib.ClipperBase.prototype.SlopesEqual = ClipperLib.ClipperBase.SlopesEqual = function ()
	{
		var a = arguments,
			alen = a.length;
		var e1, e2, pt1, pt2, pt3, pt4, UseFullRange;
		if (alen === 3) // function (e1, e2, UseFullRange)
		{
			e1 = a[0];
			e2 = a[1];
			UseFullRange = a[2];
			if (UseFullRange)
				return Int128.op_Equality(Int128.Int128Mul(e1.Delta.Y, e2.Delta.X), Int128.Int128Mul(e1.Delta.X, e2.Delta.Y));
			else
				return ClipperLib.Cast_Int64((e1.Delta.Y) * (e2.Delta.X)) === ClipperLib.Cast_Int64((e1.Delta.X) * (e2.Delta.Y));
		}
		else if (alen === 4) // function (pt1, pt2, pt3, UseFullRange)
		{
			pt1 = a[0];
			pt2 = a[1];
			pt3 = a[2];
			UseFullRange = a[3];
			if (UseFullRange)
				return Int128.op_Equality(Int128.Int128Mul(pt1.Y - pt2.Y, pt2.X - pt3.X), Int128.Int128Mul(pt1.X - pt2.X, pt2.Y - pt3.Y));
			else
				return ClipperLib.Cast_Int64((pt1.Y - pt2.Y) * (pt2.X - pt3.X)) - ClipperLib.Cast_Int64((pt1.X - pt2.X) * (pt2.Y - pt3.Y)) === 0;
		}
		else // function (pt1, pt2, pt3, pt4, UseFullRange)
		{
			pt1 = a[0];
			pt2 = a[1];
			pt3 = a[2];
			pt4 = a[3];
			UseFullRange = a[4];
			if (UseFullRange)
				return Int128.op_Equality(Int128.Int128Mul(pt1.Y - pt2.Y, pt3.X - pt4.X), Int128.Int128Mul(pt1.X - pt2.X, pt3.Y - pt4.Y));
			else
				return ClipperLib.Cast_Int64((pt1.Y - pt2.Y) * (pt3.X - pt4.X)) - ClipperLib.Cast_Int64((pt1.X - pt2.X) * (pt3.Y - pt4.Y)) === 0;
		}
	};

	ClipperLib.ClipperBase.SlopesEqual3 = function (e1, e2, UseFullRange)
	{
		if (UseFullRange)
			return Int128.op_Equality(Int128.Int128Mul(e1.Delta.Y, e2.Delta.X), Int128.Int128Mul(e1.Delta.X, e2.Delta.Y));
		else
			return ClipperLib.Cast_Int64((e1.Delta.Y) * (e2.Delta.X)) === ClipperLib.Cast_Int64((e1.Delta.X) * (e2.Delta.Y));
	};

	ClipperLib.ClipperBase.SlopesEqual4 = function (pt1, pt2, pt3, UseFullRange)
	{
		if (UseFullRange)
			return Int128.op_Equality(Int128.Int128Mul(pt1.Y - pt2.Y, pt2.X - pt3.X), Int128.Int128Mul(pt1.X - pt2.X, pt2.Y - pt3.Y));
		else
			return ClipperLib.Cast_Int64((pt1.Y - pt2.Y) * (pt2.X - pt3.X)) - ClipperLib.Cast_Int64((pt1.X - pt2.X) * (pt2.Y - pt3.Y)) === 0;
	};

	ClipperLib.ClipperBase.SlopesEqual5 = function (pt1, pt2, pt3, pt4, UseFullRange)
	{
		if (UseFullRange)
			return Int128.op_Equality(Int128.Int128Mul(pt1.Y - pt2.Y, pt3.X - pt4.X), Int128.Int128Mul(pt1.X - pt2.X, pt3.Y - pt4.Y));
		else
			return ClipperLib.Cast_Int64((pt1.Y - pt2.Y) * (pt3.X - pt4.X)) - ClipperLib.Cast_Int64((pt1.X - pt2.X) * (pt3.Y - pt4.Y)) === 0;
	};

	ClipperLib.ClipperBase.prototype.Clear = function ()
	{
		this.DisposeLocalMinimaList();
		for (var i = 0, ilen = this.m_edges.length; i < ilen; ++i)
		{
			for (var j = 0, jlen = this.m_edges[i].length; j < jlen; ++j)
				this.m_edges[i][j] = null;
			ClipperLib.Clear(this.m_edges[i]);
		}
		ClipperLib.Clear(this.m_edges);
		this.m_UseFullRange = false;
		this.m_HasOpenPaths = false;
	};

	ClipperLib.ClipperBase.prototype.DisposeLocalMinimaList = function ()
	{
		while (this.m_MinimaList !== null)
		{
			var tmpLm = this.m_MinimaList.Next;
			this.m_MinimaList = null;
			this.m_MinimaList = tmpLm;
		}
		this.m_CurrentLM = null;
	};

	ClipperLib.ClipperBase.prototype.RangeTest = function (Pt, useFullRange)
	{
		if (useFullRange.Value)
		{
			if (Pt.X > ClipperLib.ClipperBase.hiRange || Pt.Y > ClipperLib.ClipperBase.hiRange || -Pt.X > ClipperLib.ClipperBase.hiRange || -Pt.Y > ClipperLib.ClipperBase.hiRange)
				ClipperLib.Error("Coordinate outside allowed range in RangeTest().");
		}
		else if (Pt.X > ClipperLib.ClipperBase.loRange || Pt.Y > ClipperLib.ClipperBase.loRange || -Pt.X > ClipperLib.ClipperBase.loRange || -Pt.Y > ClipperLib.ClipperBase.loRange)
		{
			useFullRange.Value = true;
			this.RangeTest(Pt, useFullRange);
		}
	};

	ClipperLib.ClipperBase.prototype.InitEdge = function (e, eNext, ePrev, pt)
	{
		e.Next = eNext;
		e.Prev = ePrev;
		//e.Curr = pt;
		e.Curr.X = pt.X;
		e.Curr.Y = pt.Y;
		if (ClipperLib.use_xyz) e.Curr.Z = pt.Z;
		e.OutIdx = -1;
	};

	ClipperLib.ClipperBase.prototype.InitEdge2 = function (e, polyType)
	{
		if (e.Curr.Y >= e.Next.Curr.Y)
		{
			//e.Bot = e.Curr;
			e.Bot.X = e.Curr.X;
			e.Bot.Y = e.Curr.Y;
			if (ClipperLib.use_xyz) e.Bot.Z = e.Curr.Z;
			//e.Top = e.Next.Curr;
			e.Top.X = e.Next.Curr.X;
			e.Top.Y = e.Next.Curr.Y;
			if (ClipperLib.use_xyz) e.Top.Z = e.Next.Curr.Z;
		}
		else
		{
			//e.Top = e.Curr;
			e.Top.X = e.Curr.X;
			e.Top.Y = e.Curr.Y;
			if (ClipperLib.use_xyz) e.Top.Z = e.Curr.Z;
			//e.Bot = e.Next.Curr;
			e.Bot.X = e.Next.Curr.X;
			e.Bot.Y = e.Next.Curr.Y;
			if (ClipperLib.use_xyz) e.Bot.Z = e.Next.Curr.Z;
		}
		this.SetDx(e);
		e.PolyTyp = polyType;
	};

	ClipperLib.ClipperBase.prototype.FindNextLocMin = function (E)
	{
		var E2;
		for (;;)
		{
			while (ClipperLib.IntPoint.op_Inequality(E.Bot, E.Prev.Bot) || ClipperLib.IntPoint.op_Equality(E.Curr, E.Top))
				E = E.Next;
			if (E.Dx !== ClipperLib.ClipperBase.horizontal && E.Prev.Dx !== ClipperLib.ClipperBase.horizontal)
				break;
			while (E.Prev.Dx === ClipperLib.ClipperBase.horizontal)
				E = E.Prev;
			E2 = E;
			while (E.Dx === ClipperLib.ClipperBase.horizontal)
				E = E.Next;
			if (E.Top.Y === E.Prev.Bot.Y)
				continue;
			//ie just an intermediate horz.
			if (E2.Prev.Bot.X < E.Bot.X)
				E = E2;
			break;
		}
		return E;
	};

	ClipperLib.ClipperBase.prototype.ProcessBound = function (E, LeftBoundIsForward)
	{
		var EStart;
		var Result = E;
		var Horz;

		if (Result.OutIdx === ClipperLib.ClipperBase.Skip)
		{
			//check if there are edges beyond the skip edge in the bound and if so
			//create another LocMin and calling ProcessBound once more ...
			E = Result;
			if (LeftBoundIsForward)
			{
				while (E.Top.Y === E.Next.Bot.Y) E = E.Next;
				while (E !== Result && E.Dx === ClipperLib.ClipperBase.horizontal) E = E.Prev;
			}
			else
			{
				while (E.Top.Y === E.Prev.Bot.Y) E = E.Prev;
				while (E !== Result && E.Dx === ClipperLib.ClipperBase.horizontal) E = E.Next;
			}
			if (E === Result)
			{
				if (LeftBoundIsForward) Result = E.Next;
				else Result = E.Prev;
			}
			else
			{
				//there are more edges in the bound beyond result starting with E
				if (LeftBoundIsForward)
					E = Result.Next;
				else
					E = Result.Prev;
				var locMin = new ClipperLib.LocalMinima();
				locMin.Next = null;
				locMin.Y = E.Bot.Y;
				locMin.LeftBound = null;
				locMin.RightBound = E;
				E.WindDelta = 0;
				Result = this.ProcessBound(E, LeftBoundIsForward);
				this.InsertLocalMinima(locMin);
			}
			return Result;
		}

		if (E.Dx === ClipperLib.ClipperBase.horizontal)
		{
			//We need to be careful with open paths because this may not be a
			//true local minima (ie E may be following a skip edge).
			//Also, consecutive horz. edges may start heading left before going right.
			if (LeftBoundIsForward) EStart = E.Prev;
			else EStart = E.Next;

			if (EStart.Dx === ClipperLib.ClipperBase.horizontal) //ie an adjoining horizontal skip edge
			{
				if (EStart.Bot.X !== E.Bot.X && EStart.Top.X !== E.Bot.X)
					this.ReverseHorizontal(E);
			}
			else if (EStart.Bot.X !== E.Bot.X)
				this.ReverseHorizontal(E);
		}

		EStart = E;
		if (LeftBoundIsForward)
		{
			while (Result.Top.Y === Result.Next.Bot.Y && Result.Next.OutIdx !== ClipperLib.ClipperBase.Skip)
				Result = Result.Next;
			if (Result.Dx === ClipperLib.ClipperBase.horizontal && Result.Next.OutIdx !== ClipperLib.ClipperBase.Skip)
			{
				//nb: at the top of a bound, horizontals are added to the bound
				//only when the preceding edge attaches to the horizontal's left vertex
				//unless a Skip edge is encountered when that becomes the top divide
				Horz = Result;
				while (Horz.Prev.Dx === ClipperLib.ClipperBase.horizontal)
					Horz = Horz.Prev;
				if (Horz.Prev.Top.X > Result.Next.Top.X)
					Result = Horz.Prev;
			}
			while (E !== Result)
			{
				E.NextInLML = E.Next;
				if (E.Dx === ClipperLib.ClipperBase.horizontal && E !== EStart && E.Bot.X !== E.Prev.Top.X)
					this.ReverseHorizontal(E);
				E = E.Next;
			}
			if (E.Dx === ClipperLib.ClipperBase.horizontal && E !== EStart && E.Bot.X !== E.Prev.Top.X)
				this.ReverseHorizontal(E);
			Result = Result.Next;
			//move to the edge just beyond current bound
		}
		else
		{
			while (Result.Top.Y === Result.Prev.Bot.Y && Result.Prev.OutIdx !== ClipperLib.ClipperBase.Skip)
				Result = Result.Prev;
			if (Result.Dx === ClipperLib.ClipperBase.horizontal && Result.Prev.OutIdx !== ClipperLib.ClipperBase.Skip)
			{
				Horz = Result;
				while (Horz.Next.Dx === ClipperLib.ClipperBase.horizontal)
					Horz = Horz.Next;
				if (Horz.Next.Top.X === Result.Prev.Top.X || Horz.Next.Top.X > Result.Prev.Top.X)
				{
					Result = Horz.Next;
				}
			}
			while (E !== Result)
			{
				E.NextInLML = E.Prev;
				if (E.Dx === ClipperLib.ClipperBase.horizontal && E !== EStart && E.Bot.X !== E.Next.Top.X)
					this.ReverseHorizontal(E);
				E = E.Prev;
			}
			if (E.Dx === ClipperLib.ClipperBase.horizontal && E !== EStart && E.Bot.X !== E.Next.Top.X)
				this.ReverseHorizontal(E);
			Result = Result.Prev;
			//move to the edge just beyond current bound
		}

		return Result;
	};

	ClipperLib.ClipperBase.prototype.AddPath = function (pg, polyType, Closed)
	{
		if (ClipperLib.use_lines)
		{
			if (!Closed && polyType === ClipperLib.PolyType.ptClip)
				ClipperLib.Error("AddPath: Open paths must be subject.");
		}
		else
		{
			if (!Closed)
				ClipperLib.Error("AddPath: Open paths have been disabled.");
		}
		var highI = pg.length - 1;
		if (Closed)
			while (highI > 0 && (ClipperLib.IntPoint.op_Equality(pg[highI], pg[0])))
				--highI;
		while (highI > 0 && (ClipperLib.IntPoint.op_Equality(pg[highI], pg[highI - 1])))
			--highI;
		if ((Closed && highI < 2) || (!Closed && highI < 1))
			return false;
		//create a new edge array ...
		var edges = new Array();
		for (var i = 0; i <= highI; i++)
			edges.push(new ClipperLib.TEdge());
		var IsFlat = true;
		//1. Basic (first) edge initialization ...

		//edges[1].Curr = pg[1];
		edges[1].Curr.X = pg[1].X;
		edges[1].Curr.Y = pg[1].Y;
		if (ClipperLib.use_xyz) edges[1].Curr.Z = pg[1].Z;

		var $1 = {
			Value: this.m_UseFullRange
		};

		this.RangeTest(pg[0], $1);
		this.m_UseFullRange = $1.Value;

		$1.Value = this.m_UseFullRange;
		this.RangeTest(pg[highI], $1);
		this.m_UseFullRange = $1.Value;

		this.InitEdge(edges[0], edges[1], edges[highI], pg[0]);
		this.InitEdge(edges[highI], edges[0], edges[highI - 1], pg[highI]);
		for (var i = highI - 1; i >= 1; --i)
		{
			$1.Value = this.m_UseFullRange;
			this.RangeTest(pg[i], $1);
			this.m_UseFullRange = $1.Value;

			this.InitEdge(edges[i], edges[i + 1], edges[i - 1], pg[i]);
		}

		var eStart = edges[0];
		//2. Remove duplicate vertices, and (when closed) collinear edges ...
		var E = eStart,
			eLoopStop = eStart;
		for (;;)
		{
			//console.log(E.Next, eStart);
			//nb: allows matching start and end points when not Closed ...
			if (E.Curr === E.Next.Curr && (Closed || E.Next !== eStart))
			{
				if (E === E.Next)
					break;
				if (E === eStart)
					eStart = E.Next;
				E = this.RemoveEdge(E);
				eLoopStop = E;
				continue;
			}
			if (E.Prev === E.Next)
				break;
			else if (Closed && ClipperLib.ClipperBase.SlopesEqual4(E.Prev.Curr, E.Curr, E.Next.Curr, this.m_UseFullRange) && (!this.PreserveCollinear || !this.Pt2IsBetweenPt1AndPt3(E.Prev.Curr, E.Curr, E.Next.Curr)))
			{
				//Collinear edges are allowed for open paths but in closed paths
				//the default is to merge adjacent collinear edges into a single edge.
				//However, if the PreserveCollinear property is enabled, only overlapping
				//collinear edges (ie spikes) will be removed from closed paths.
				if (E === eStart)
					eStart = E.Next;
				E = this.RemoveEdge(E);
				E = E.Prev;
				eLoopStop = E;
				continue;
			}
			E = E.Next;
			if ((E === eLoopStop) || (!Closed && E.Next === eStart)) break;
		}
		if ((!Closed && (E === E.Next)) || (Closed && (E.Prev === E.Next)))
			return false;
		if (!Closed)
		{
			this.m_HasOpenPaths = true;
			eStart.Prev.OutIdx = ClipperLib.ClipperBase.Skip;
		}
		//3. Do second stage of edge initialization ...
		E = eStart;
		do {
			this.InitEdge2(E, polyType);
			E = E.Next;
			if (IsFlat && E.Curr.Y !== eStart.Curr.Y)
				IsFlat = false;
		}
		while (E !== eStart)
		//4. Finally, add edge bounds to LocalMinima list ...
		//Totally flat paths must be handled differently when adding them
		//to LocalMinima list to avoid endless loops etc ...
		if (IsFlat)
		{
			if (Closed)
				return false;

			E.Prev.OutIdx = ClipperLib.ClipperBase.Skip;

			var locMin = new ClipperLib.LocalMinima();
			locMin.Next = null;
			locMin.Y = E.Bot.Y;
			locMin.LeftBound = null;
			locMin.RightBound = E;
			locMin.RightBound.Side = ClipperLib.EdgeSide.esRight;
			locMin.RightBound.WindDelta = 0;

			for (;;)
			{
				if (E.Bot.X !== E.Prev.Top.X) this.ReverseHorizontal(E);
				if (E.Next.OutIdx === ClipperLib.ClipperBase.Skip) break;
				E.NextInLML = E.Next;
				E = E.Next;
			}
			this.InsertLocalMinima(locMin);
			this.m_edges.push(edges);
			return true;
		}
		this.m_edges.push(edges);
		var leftBoundIsForward;
		var EMin = null;

		//workaround to avoid an endless loop in the while loop below when
		//open paths have matching start and end points ...
		if (ClipperLib.IntPoint.op_Equality(E.Prev.Bot, E.Prev.Top))
			E = E.Next;

		for (;;)
		{
			E = this.FindNextLocMin(E);
			if (E === EMin)
				break;
			else if (EMin === null)
				EMin = E;
			//E and E.Prev now share a local minima (left aligned if horizontal).
			//Compare their slopes to find which starts which bound ...
			var locMin = new ClipperLib.LocalMinima();
			locMin.Next = null;
			locMin.Y = E.Bot.Y;
			if (E.Dx < E.Prev.Dx)
			{
				locMin.LeftBound = E.Prev;
				locMin.RightBound = E;
				leftBoundIsForward = false;
				//Q.nextInLML = Q.prev
			}
			else
			{
				locMin.LeftBound = E;
				locMin.RightBound = E.Prev;
				leftBoundIsForward = true;
				//Q.nextInLML = Q.next
			}
			locMin.LeftBound.Side = ClipperLib.EdgeSide.esLeft;
			locMin.RightBound.Side = ClipperLib.EdgeSide.esRight;
			if (!Closed)
				locMin.LeftBound.WindDelta = 0;
			else if (locMin.LeftBound.Next === locMin.RightBound)
				locMin.LeftBound.WindDelta = -1;
			else
				locMin.LeftBound.WindDelta = 1;
			locMin.RightBound.WindDelta = -locMin.LeftBound.WindDelta;
			E = this.ProcessBound(locMin.LeftBound, leftBoundIsForward);
			if (E.OutIdx === ClipperLib.ClipperBase.Skip)
				E = this.ProcessBound(E, leftBoundIsForward);
			var E2 = this.ProcessBound(locMin.RightBound, !leftBoundIsForward);
			if (E2.OutIdx === ClipperLib.ClipperBase.Skip) E2 = this.ProcessBound(E2, !leftBoundIsForward);
			if (locMin.LeftBound.OutIdx === ClipperLib.ClipperBase.Skip)
				locMin.LeftBound = null;
			else if (locMin.RightBound.OutIdx === ClipperLib.ClipperBase.Skip)
				locMin.RightBound = null;
			this.InsertLocalMinima(locMin);
			if (!leftBoundIsForward)
				E = E2;
		}
		return true;
	};

	ClipperLib.ClipperBase.prototype.AddPaths = function (ppg, polyType, closed)
	{
		//  console.log("-------------------------------------------");
		//  console.log(JSON.stringify(ppg));
		var result = false;
		for (var i = 0, ilen = ppg.length; i < ilen; ++i)
			if (this.AddPath(ppg[i], polyType, closed))
				result = true;
		return result;
	};

	ClipperLib.ClipperBase.prototype.Pt2IsBetweenPt1AndPt3 = function (pt1, pt2, pt3)
	{
		if ((ClipperLib.IntPoint.op_Equality(pt1, pt3)) || (ClipperLib.IntPoint.op_Equality(pt1, pt2)) || (ClipperLib.IntPoint.op_Equality(pt3, pt2)))

			//if ((pt1 == pt3) || (pt1 == pt2) || (pt3 == pt2))
			return false;

		else if (pt1.X !== pt3.X)
			return (pt2.X > pt1.X) === (pt2.X < pt3.X);
		else
			return (pt2.Y > pt1.Y) === (pt2.Y < pt3.Y);
	};

	ClipperLib.ClipperBase.prototype.RemoveEdge = function (e)
	{
		//removes e from double_linked_list (but without removing from memory)
		e.Prev.Next = e.Next;
		e.Next.Prev = e.Prev;
		var result = e.Next;
		e.Prev = null; //flag as removed (see ClipperBase.Clear)
		return result;
	};

	ClipperLib.ClipperBase.prototype.SetDx = function (e)
	{
		e.Delta.X = (e.Top.X - e.Bot.X);
		e.Delta.Y = (e.Top.Y - e.Bot.Y);
		if (e.Delta.Y === 0) e.Dx = ClipperLib.ClipperBase.horizontal;
		else e.Dx = (e.Delta.X) / (e.Delta.Y);
	};

	ClipperLib.ClipperBase.prototype.InsertLocalMinima = function (newLm)
	{
		if (this.m_MinimaList === null)
		{
			this.m_MinimaList = newLm;
		}
		else if (newLm.Y >= this.m_MinimaList.Y)
		{
			newLm.Next = this.m_MinimaList;
			this.m_MinimaList = newLm;
		}
		else
		{
			var tmpLm = this.m_MinimaList;
			while (tmpLm.Next !== null && (newLm.Y < tmpLm.Next.Y))
				tmpLm = tmpLm.Next;
			newLm.Next = tmpLm.Next;
			tmpLm.Next = newLm;
		}
	};

	ClipperLib.ClipperBase.prototype.PopLocalMinima = function (Y, current)
	{
		current.v = this.m_CurrentLM;
		if (this.m_CurrentLM !== null && this.m_CurrentLM.Y === Y)
		{
			this.m_CurrentLM = this.m_CurrentLM.Next;
			return true;
		}
		return false;
	};

	ClipperLib.ClipperBase.prototype.ReverseHorizontal = function (e)
	{
		//swap horizontal edges' top and bottom x's so they follow the natural
		//progression of the bounds - ie so their xbots will align with the
		//adjoining lower edge. [Helpful in the ProcessHorizontal() method.]
		var tmp = e.Top.X;
		e.Top.X = e.Bot.X;
		e.Bot.X = tmp;
		if (ClipperLib.use_xyz)
		{
			tmp = e.Top.Z;
			e.Top.Z = e.Bot.Z;
			e.Bot.Z = tmp;
		}
	};

	ClipperLib.ClipperBase.prototype.Reset = function ()
	{
		this.m_CurrentLM = this.m_MinimaList;
		if (this.m_CurrentLM === null) //ie nothing to process
			return;
		//reset all edges ...
		this.m_Scanbeam = null;
		var lm = this.m_MinimaList;
		while (lm !== null)
		{
			this.InsertScanbeam(lm.Y);
			var e = lm.LeftBound;
			if (e !== null)
			{
				//e.Curr = e.Bot;
				e.Curr.X = e.Bot.X;
				e.Curr.Y = e.Bot.Y;
				if (ClipperLib.use_xyz) e.Curr.Z = e.Bot.Z;
				e.OutIdx = ClipperLib.ClipperBase.Unassigned;
			}
			e = lm.RightBound;
			if (e !== null)
			{
				//e.Curr = e.Bot;
				e.Curr.X = e.Bot.X;
				e.Curr.Y = e.Bot.Y;
				if (ClipperLib.use_xyz) e.Curr.Z = e.Bot.Z;
				e.OutIdx = ClipperLib.ClipperBase.Unassigned;
			}
			lm = lm.Next;
		}
		this.m_ActiveEdges = null;
	};

	ClipperLib.ClipperBase.prototype.InsertScanbeam = function (Y)
	{
		//single-linked list: sorted descending, ignoring dups.
		if (this.m_Scanbeam === null)
		{
			this.m_Scanbeam = new ClipperLib.Scanbeam();
			this.m_Scanbeam.Next = null;
			this.m_Scanbeam.Y = Y;
		}
		else if (Y > this.m_Scanbeam.Y)
		{
			var newSb = new ClipperLib.Scanbeam();
			newSb.Y = Y;
			newSb.Next = this.m_Scanbeam;
			this.m_Scanbeam = newSb;
		}
		else
		{
			var sb2 = this.m_Scanbeam;
			while (sb2.Next !== null && Y <= sb2.Next.Y)
			{
				sb2 = sb2.Next;
			}
			if (Y === sb2.Y)
			{
				return;
			} //ie ignores duplicates
			var newSb1 = new ClipperLib.Scanbeam();
			newSb1.Y = Y;
			newSb1.Next = sb2.Next;
			sb2.Next = newSb1;
		}
	};

	ClipperLib.ClipperBase.prototype.PopScanbeam = function (Y)
	{
		if (this.m_Scanbeam === null)
		{
			Y.v = 0;
			return false;
		}
		Y.v = this.m_Scanbeam.Y;
		this.m_Scanbeam = this.m_Scanbeam.Next;
		return true;
	};

	ClipperLib.ClipperBase.prototype.LocalMinimaPending = function ()
	{
		return (this.m_CurrentLM !== null);
	};

	ClipperLib.ClipperBase.prototype.CreateOutRec = function ()
	{
		var result = new ClipperLib.OutRec();
		result.Idx = ClipperLib.ClipperBase.Unassigned;
		result.IsHole = false;
		result.IsOpen = false;
		result.FirstLeft = null;
		result.Pts = null;
		result.BottomPt = null;
		result.PolyNode = null;
		this.m_PolyOuts.push(result);
		result.Idx = this.m_PolyOuts.length - 1;
		return result;
	};

	ClipperLib.ClipperBase.prototype.DisposeOutRec = function (index)
	{
		var outRec = this.m_PolyOuts[index];
		outRec.Pts = null;
		outRec = null;
		this.m_PolyOuts[index] = null;
	};

	ClipperLib.ClipperBase.prototype.UpdateEdgeIntoAEL = function (e)
	{
		if (e.NextInLML === null)
		{
			ClipperLib.Error("UpdateEdgeIntoAEL: invalid call");
		}
		var AelPrev = e.PrevInAEL;
		var AelNext = e.NextInAEL;
		e.NextInLML.OutIdx = e.OutIdx;
		if (AelPrev !== null)
		{
			AelPrev.NextInAEL = e.NextInLML;
		}
		else
		{
			this.m_ActiveEdges = e.NextInLML;
		}
		if (AelNext !== null)
		{
			AelNext.PrevInAEL = e.NextInLML;
		}
		e.NextInLML.Side = e.Side;
		e.NextInLML.WindDelta = e.WindDelta;
		e.NextInLML.WindCnt = e.WindCnt;
		e.NextInLML.WindCnt2 = e.WindCnt2;
		e = e.NextInLML;
		e.Curr.X = e.Bot.X;
		e.Curr.Y = e.Bot.Y;
		e.PrevInAEL = AelPrev;
		e.NextInAEL = AelNext;
		if (!ClipperLib.ClipperBase.IsHorizontal(e))
		{
			this.InsertScanbeam(e.Top.Y);
		}
		return e;
	};

	ClipperLib.ClipperBase.prototype.SwapPositionsInAEL = function (edge1, edge2)
	{
		//check that one or other edge hasn't already been removed from AEL ...
		if (edge1.NextInAEL === edge1.PrevInAEL || edge2.NextInAEL === edge2.PrevInAEL)
		{
			return;
		}

		if (edge1.NextInAEL === edge2)
		{
			var next = edge2.NextInAEL;
			if (next !== null)
			{
				next.PrevInAEL = edge1;
			}
			var prev = edge1.PrevInAEL;
			if (prev !== null)
			{
				prev.NextInAEL = edge2;
			}
			edge2.PrevInAEL = prev;
			edge2.NextInAEL = edge1;
			edge1.PrevInAEL = edge2;
			edge1.NextInAEL = next;
		}
		else if (edge2.NextInAEL === edge1)
		{
			var next1 = edge1.NextInAEL;
			if (next1 !== null)
			{
				next1.PrevInAEL = edge2;
			}
			var prev1 = edge2.PrevInAEL;
			if (prev1 !== null)
			{
				prev1.NextInAEL = edge1;
			}
			edge1.PrevInAEL = prev1;
			edge1.NextInAEL = edge2;
			edge2.PrevInAEL = edge1;
			edge2.NextInAEL = next1;
		}
		else
		{
			var next2 = edge1.NextInAEL;
			var prev2 = edge1.PrevInAEL;
			edge1.NextInAEL = edge2.NextInAEL;
			if (edge1.NextInAEL !== null)
			{
				edge1.NextInAEL.PrevInAEL = edge1;
			}
			edge1.PrevInAEL = edge2.PrevInAEL;
			if (edge1.PrevInAEL !== null)
			{
				edge1.PrevInAEL.NextInAEL = edge1;
			}
			edge2.NextInAEL = next2;
			if (edge2.NextInAEL !== null)
			{
				edge2.NextInAEL.PrevInAEL = edge2;
			}
			edge2.PrevInAEL = prev2;
			if (edge2.PrevInAEL !== null)
			{
				edge2.PrevInAEL.NextInAEL = edge2;
			}
		}

		if (edge1.PrevInAEL === null)
		{
			this.m_ActiveEdges = edge1;
		}
		else
		{
			if (edge2.PrevInAEL === null)
			{
				this.m_ActiveEdges = edge2;
			}
		}
	};

	ClipperLib.ClipperBase.prototype.DeleteFromAEL = function (e)
	{
		var AelPrev = e.PrevInAEL;
		var AelNext = e.NextInAEL;
		if (AelPrev === null && AelNext === null && e !== this.m_ActiveEdges)
		{
			return;
		} //already deleted
		if (AelPrev !== null)
		{
			AelPrev.NextInAEL = AelNext;
		}
		else
		{
			this.m_ActiveEdges = AelNext;
		}
		if (AelNext !== null)
		{
			AelNext.PrevInAEL = AelPrev;
		}
		e.NextInAEL = null;
		e.PrevInAEL = null;
	}

	// public Clipper(int InitOptions = 0)
	/**
	 * @suppress {missingProperties}
	 */
	ClipperLib.Clipper = function (InitOptions)
	{
		if (typeof (InitOptions) === "undefined") InitOptions = 0;
		this.m_PolyOuts = null;
		this.m_ClipType = ClipperLib.ClipType.ctIntersection;
		this.m_Scanbeam = null;
		this.m_Maxima = null;
		this.m_ActiveEdges = null;
		this.m_SortedEdges = null;
		this.m_IntersectList = null;
		this.m_IntersectNodeComparer = null;
		this.m_ExecuteLocked = false;
		this.m_ClipFillType = ClipperLib.PolyFillType.pftEvenOdd;
		this.m_SubjFillType = ClipperLib.PolyFillType.pftEvenOdd;
		this.m_Joins = null;
		this.m_GhostJoins = null;
		this.m_UsingPolyTree = false;
		this.ReverseSolution = false;
		this.StrictlySimple = false;

		ClipperLib.ClipperBase.call(this);

		this.m_Scanbeam = null;
		this.m_Maxima = null;
		this.m_ActiveEdges = null;
		this.m_SortedEdges = null;
		this.m_IntersectList = new Array();
		this.m_IntersectNodeComparer = ClipperLib.MyIntersectNodeSort.Compare;
		this.m_ExecuteLocked = false;
		this.m_UsingPolyTree = false;
		this.m_PolyOuts = new Array();
		this.m_Joins = new Array();
		this.m_GhostJoins = new Array();
		this.ReverseSolution = (1 & InitOptions) !== 0;
		this.StrictlySimple = (2 & InitOptions) !== 0;
		this.PreserveCollinear = (4 & InitOptions) !== 0;
		if (ClipperLib.use_xyz)
		{
			this.ZFillFunction = null; // function (IntPoint vert1, IntPoint vert2, ref IntPoint intersectPt);
		}
	};

	ClipperLib.Clipper.ioReverseSolution = 1;
	ClipperLib.Clipper.ioStrictlySimple = 2;
	ClipperLib.Clipper.ioPreserveCollinear = 4;

	ClipperLib.Clipper.prototype.Clear = function ()
	{
		if (this.m_edges.length === 0)
			return;
		//avoids problems with ClipperBase destructor
		this.DisposeAllPolyPts();
		ClipperLib.ClipperBase.prototype.Clear.call(this);
	};

	ClipperLib.Clipper.prototype.InsertMaxima = function (X)
	{
		//double-linked list: sorted ascending, ignoring dups.
		var newMax = new ClipperLib.Maxima();
		newMax.X = X;
		if (this.m_Maxima === null)
		{
			this.m_Maxima = newMax;
			this.m_Maxima.Next = null;
			this.m_Maxima.Prev = null;
		}
		else if (X < this.m_Maxima.X)
		{
			newMax.Next = this.m_Maxima;
			newMax.Prev = null;
			this.m_Maxima = newMax;
		}
		else
		{
			var m = this.m_Maxima;
			while (m.Next !== null && X >= m.Next.X)
			{
				m = m.Next;
			}
			if (X === m.X)
			{
				return;
			} //ie ignores duplicates (& CG to clean up newMax)
			//insert newMax between m and m.Next ...
			newMax.Next = m.Next;
			newMax.Prev = m;
			if (m.Next !== null)
			{
				m.Next.Prev = newMax;
			}
			m.Next = newMax;
		}
	};

	// ************************************
	ClipperLib.Clipper.prototype.Execute = function ()
	{
		var a = arguments,
			alen = a.length,
			ispolytree = a[1] instanceof ClipperLib.PolyTree;
		if (alen === 4 && !ispolytree) // function (clipType, solution, subjFillType, clipFillType)
		{
			var clipType = a[0],
				solution = a[1],
				subjFillType = a[2],
				clipFillType = a[3];
			if (this.m_ExecuteLocked)
				return false;
			if (this.m_HasOpenPaths)
				ClipperLib.Error("Error: PolyTree struct is needed for open path clipping.");
			this.m_ExecuteLocked = true;
			ClipperLib.Clear(solution);
			this.m_SubjFillType = subjFillType;
			this.m_ClipFillType = clipFillType;
			this.m_ClipType = clipType;
			this.m_UsingPolyTree = false;
			try
			{
				var succeeded = this.ExecuteInternal();
				//build the return polygons ...
				if (succeeded) this.BuildResult(solution);
			}
			finally
			{
				this.DisposeAllPolyPts();
				this.m_ExecuteLocked = false;
			}
			return succeeded;
		}
		else if (alen === 4 && ispolytree) // function (clipType, polytree, subjFillType, clipFillType)
		{
			var clipType = a[0],
				polytree = a[1],
				subjFillType = a[2],
				clipFillType = a[3];
			if (this.m_ExecuteLocked)
				return false;
			this.m_ExecuteLocked = true;
			this.m_SubjFillType = subjFillType;
			this.m_ClipFillType = clipFillType;
			this.m_ClipType = clipType;
			this.m_UsingPolyTree = true;
			try
			{
				var succeeded = this.ExecuteInternal();
				//build the return polygons ...
				if (succeeded) this.BuildResult2(polytree);
			}
			finally
			{
				this.DisposeAllPolyPts();
				this.m_ExecuteLocked = false;
			}
			return succeeded;
		}
		else if (alen === 2 && !ispolytree) // function (clipType, solution)
		{
			var clipType = a[0],
				solution = a[1];
			return this.Execute(clipType, solution, ClipperLib.PolyFillType.pftEvenOdd, ClipperLib.PolyFillType.pftEvenOdd);
		}
		else if (alen === 2 && ispolytree) // function (clipType, polytree)
		{
			var clipType = a[0],
				polytree = a[1];
			return this.Execute(clipType, polytree, ClipperLib.PolyFillType.pftEvenOdd, ClipperLib.PolyFillType.pftEvenOdd);
		}
	};

	ClipperLib.Clipper.prototype.FixHoleLinkage = function (outRec)
	{
		//skip if an outermost polygon or
		//already already points to the correct FirstLeft ...
		if (outRec.FirstLeft === null || (outRec.IsHole !== outRec.FirstLeft.IsHole && outRec.FirstLeft.Pts !== null))
			return;
		var orfl = outRec.FirstLeft;
		while (orfl !== null && ((orfl.IsHole === outRec.IsHole) || orfl.Pts === null))
			orfl = orfl.FirstLeft;
		outRec.FirstLeft = orfl;
	};

	ClipperLib.Clipper.prototype.ExecuteInternal = function ()
	{
		try
		{
			this.Reset();
			this.m_SortedEdges = null;
			this.m_Maxima = null;

			var botY = {},
				topY = {};

			if (!this.PopScanbeam(botY))
			{
				return false;
			}
			this.InsertLocalMinimaIntoAEL(botY.v);
			while (this.PopScanbeam(topY) || this.LocalMinimaPending())
			{
				this.ProcessHorizontals();
				this.m_GhostJoins.length = 0;
				if (!this.ProcessIntersections(topY.v))
				{
					return false;
				}
				this.ProcessEdgesAtTopOfScanbeam(topY.v);
				botY.v = topY.v;
				this.InsertLocalMinimaIntoAEL(botY.v);
			}

			//fix orientations ...
			var outRec, i, ilen;
			//fix orientations ...
			for (i = 0, ilen = this.m_PolyOuts.length; i < ilen; i++)
			{
				outRec = this.m_PolyOuts[i];
				if (outRec.Pts === null || outRec.IsOpen) continue;
				if ((outRec.IsHole ^ this.ReverseSolution) == (this.Area$1(outRec) > 0))
					this.ReversePolyPtLinks(outRec.Pts);
			}

			this.JoinCommonEdges();

			for (i = 0, ilen = this.m_PolyOuts.length; i < ilen; i++)
			{
				outRec = this.m_PolyOuts[i];
				if (outRec.Pts === null)
					continue;
				else if (outRec.IsOpen)
					this.FixupOutPolyline(outRec);
				else
					this.FixupOutPolygon(outRec);
			}

			if (this.StrictlySimple) this.DoSimplePolygons();
			return true;
		}
		//catch { return false; }
		finally
		{
			this.m_Joins.length = 0;
			this.m_GhostJoins.length = 0;
		}
	};

	ClipperLib.Clipper.prototype.DisposeAllPolyPts = function ()
	{
		for (var i = 0, ilen = this.m_PolyOuts.length; i < ilen; ++i)
			this.DisposeOutRec(i);
		ClipperLib.Clear(this.m_PolyOuts);
	};

	ClipperLib.Clipper.prototype.AddJoin = function (Op1, Op2, OffPt)
	{
		var j = new ClipperLib.Join();
		j.OutPt1 = Op1;
		j.OutPt2 = Op2;
		//j.OffPt = OffPt;
		j.OffPt.X = OffPt.X;
		j.OffPt.Y = OffPt.Y;
		if (ClipperLib.use_xyz) j.OffPt.Z = OffPt.Z;
		this.m_Joins.push(j);
	};

	ClipperLib.Clipper.prototype.AddGhostJoin = function (Op, OffPt)
	{
		var j = new ClipperLib.Join();
		j.OutPt1 = Op;
		//j.OffPt = OffPt;
		j.OffPt.X = OffPt.X;
		j.OffPt.Y = OffPt.Y;
		if (ClipperLib.use_xyz) j.OffPt.Z = OffPt.Z;
		this.m_GhostJoins.push(j);
	};

	//if (ClipperLib.use_xyz)
	//{
	ClipperLib.Clipper.prototype.SetZ = function (pt, e1, e2)
	{
		if (this.ZFillFunction !== null)
		{
			if (pt.Z !== 0 || this.ZFillFunction === null) return;
			else if (ClipperLib.IntPoint.op_Equality(pt, e1.Bot)) pt.Z = e1.Bot.Z;
			else if (ClipperLib.IntPoint.op_Equality(pt, e1.Top)) pt.Z = e1.Top.Z;
			else if (ClipperLib.IntPoint.op_Equality(pt, e2.Bot)) pt.Z = e2.Bot.Z;
			else if (ClipperLib.IntPoint.op_Equality(pt, e2.Top)) pt.Z = e2.Top.Z;
			else this.ZFillFunction(e1.Bot, e1.Top, e2.Bot, e2.Top, pt);
		}
	};
	//}

	ClipperLib.Clipper.prototype.InsertLocalMinimaIntoAEL = function (botY)
	{
		var lm = {};

		var lb;
		var rb;
		while (this.PopLocalMinima(botY, lm))
		{
			lb = lm.v.LeftBound;
			rb = lm.v.RightBound;

			var Op1 = null;
			if (lb === null)
			{
				this.InsertEdgeIntoAEL(rb, null);
				this.SetWindingCount(rb);
				if (this.IsContributing(rb))
					Op1 = this.AddOutPt(rb, rb.Bot);
			}
			else if (rb === null)
			{
				this.InsertEdgeIntoAEL(lb, null);
				this.SetWindingCount(lb);
				if (this.IsContributing(lb))
					Op1 = this.AddOutPt(lb, lb.Bot);
				this.InsertScanbeam(lb.Top.Y);
			}
			else
			{
				this.InsertEdgeIntoAEL(lb, null);
				this.InsertEdgeIntoAEL(rb, lb);
				this.SetWindingCount(lb);
				rb.WindCnt = lb.WindCnt;
				rb.WindCnt2 = lb.WindCnt2;
				if (this.IsContributing(lb))
					Op1 = this.AddLocalMinPoly(lb, rb, lb.Bot);
				this.InsertScanbeam(lb.Top.Y);
			}
			if (rb !== null)
			{
				if (ClipperLib.ClipperBase.IsHorizontal(rb))
				{
					if (rb.NextInLML !== null)
					{
						this.InsertScanbeam(rb.NextInLML.Top.Y);
					}
					this.AddEdgeToSEL(rb);
				}
				else
				{
					this.InsertScanbeam(rb.Top.Y);
				}
			}
			if (lb === null || rb === null) continue;
			//if output polygons share an Edge with a horizontal rb, they'll need joining later ...
			if (Op1 !== null && ClipperLib.ClipperBase.IsHorizontal(rb) && this.m_GhostJoins.length > 0 && rb.WindDelta !== 0)
			{
				for (var i = 0, ilen = this.m_GhostJoins.length; i < ilen; i++)
				{
					//if the horizontal Rb and a 'ghost' horizontal overlap, then convert
					//the 'ghost' join to a real join ready for later ...
					var j = this.m_GhostJoins[i];

					if (this.HorzSegmentsOverlap(j.OutPt1.Pt.X, j.OffPt.X, rb.Bot.X, rb.Top.X))
						this.AddJoin(j.OutPt1, Op1, j.OffPt);
				}
			}

			if (lb.OutIdx >= 0 && lb.PrevInAEL !== null &&
				lb.PrevInAEL.Curr.X === lb.Bot.X &&
				lb.PrevInAEL.OutIdx >= 0 &&
				ClipperLib.ClipperBase.SlopesEqual5(lb.PrevInAEL.Curr, lb.PrevInAEL.Top, lb.Curr, lb.Top, this.m_UseFullRange) &&
				lb.WindDelta !== 0 && lb.PrevInAEL.WindDelta !== 0)
			{
				var Op2 = this.AddOutPt(lb.PrevInAEL, lb.Bot);
				this.AddJoin(Op1, Op2, lb.Top);
			}
			if (lb.NextInAEL !== rb)
			{
				if (rb.OutIdx >= 0 && rb.PrevInAEL.OutIdx >= 0 &&
					ClipperLib.ClipperBase.SlopesEqual5(rb.PrevInAEL.Curr, rb.PrevInAEL.Top, rb.Curr, rb.Top, this.m_UseFullRange) &&
					rb.WindDelta !== 0 && rb.PrevInAEL.WindDelta !== 0)
				{
					var Op2 = this.AddOutPt(rb.PrevInAEL, rb.Bot);
					this.AddJoin(Op1, Op2, rb.Top);
				}
				var e = lb.NextInAEL;
				if (e !== null)
					while (e !== rb)
					{
						//nb: For calculating winding counts etc, IntersectEdges() assumes
						//that param1 will be to the right of param2 ABOVE the intersection ...
						this.IntersectEdges(rb, e, lb.Curr);
						//order important here
						e = e.NextInAEL;
					}
			}
		}
	};

	ClipperLib.Clipper.prototype.InsertEdgeIntoAEL = function (edge, startEdge)
	{
		if (this.m_ActiveEdges === null)
		{
			edge.PrevInAEL = null;
			edge.NextInAEL = null;
			this.m_ActiveEdges = edge;
		}
		else if (startEdge === null && this.E2InsertsBeforeE1(this.m_ActiveEdges, edge))
		{
			edge.PrevInAEL = null;
			edge.NextInAEL = this.m_ActiveEdges;
			this.m_ActiveEdges.PrevInAEL = edge;
			this.m_ActiveEdges = edge;
		}
		else
		{
			if (startEdge === null)
				startEdge = this.m_ActiveEdges;
			while (startEdge.NextInAEL !== null && !this.E2InsertsBeforeE1(startEdge.NextInAEL, edge))
				startEdge = startEdge.NextInAEL;
			edge.NextInAEL = startEdge.NextInAEL;
			if (startEdge.NextInAEL !== null)
				startEdge.NextInAEL.PrevInAEL = edge;
			edge.PrevInAEL = startEdge;
			startEdge.NextInAEL = edge;
		}
	};

	ClipperLib.Clipper.prototype.E2InsertsBeforeE1 = function (e1, e2)
	{
		if (e2.Curr.X === e1.Curr.X)
		{
			if (e2.Top.Y > e1.Top.Y)
				return e2.Top.X < ClipperLib.Clipper.TopX(e1, e2.Top.Y);
			else
				return e1.Top.X > ClipperLib.Clipper.TopX(e2, e1.Top.Y);
		}
		else
			return e2.Curr.X < e1.Curr.X;
	};

	ClipperLib.Clipper.prototype.IsEvenOddFillType = function (edge)
	{
		if (edge.PolyTyp === ClipperLib.PolyType.ptSubject)
			return this.m_SubjFillType === ClipperLib.PolyFillType.pftEvenOdd;
		else
			return this.m_ClipFillType === ClipperLib.PolyFillType.pftEvenOdd;
	};

	ClipperLib.Clipper.prototype.IsEvenOddAltFillType = function (edge)
	{
		if (edge.PolyTyp === ClipperLib.PolyType.ptSubject)
			return this.m_ClipFillType === ClipperLib.PolyFillType.pftEvenOdd;
		else
			return this.m_SubjFillType === ClipperLib.PolyFillType.pftEvenOdd;
	};

	ClipperLib.Clipper.prototype.IsContributing = function (edge)
	{
		var pft, pft2;
		if (edge.PolyTyp === ClipperLib.PolyType.ptSubject)
		{
			pft = this.m_SubjFillType;
			pft2 = this.m_ClipFillType;
		}
		else
		{
			pft = this.m_ClipFillType;
			pft2 = this.m_SubjFillType;
		}
		switch (pft)
		{
		case ClipperLib.PolyFillType.pftEvenOdd:
			if (edge.WindDelta === 0 && edge.WindCnt !== 1)
				return false;
			break;
		case ClipperLib.PolyFillType.pftNonZero:
			if (Math.abs(edge.WindCnt) !== 1)
				return false;
			break;
		case ClipperLib.PolyFillType.pftPositive:
			if (edge.WindCnt !== 1)
				return false;
			break;
		default:
			if (edge.WindCnt !== -1)
				return false;
			break;
		}
		switch (this.m_ClipType)
		{
		case ClipperLib.ClipType.ctIntersection:
			switch (pft2)
			{
			case ClipperLib.PolyFillType.pftEvenOdd:
			case ClipperLib.PolyFillType.pftNonZero:
				return (edge.WindCnt2 !== 0);
			case ClipperLib.PolyFillType.pftPositive:
				return (edge.WindCnt2 > 0);
			default:
				return (edge.WindCnt2 < 0);
			}
		case ClipperLib.ClipType.ctUnion:
			switch (pft2)
			{
			case ClipperLib.PolyFillType.pftEvenOdd:
			case ClipperLib.PolyFillType.pftNonZero:
				return (edge.WindCnt2 === 0);
			case ClipperLib.PolyFillType.pftPositive:
				return (edge.WindCnt2 <= 0);
			default:
				return (edge.WindCnt2 >= 0);
			}
		case ClipperLib.ClipType.ctDifference:
			if (edge.PolyTyp === ClipperLib.PolyType.ptSubject)
				switch (pft2)
				{
				case ClipperLib.PolyFillType.pftEvenOdd:
				case ClipperLib.PolyFillType.pftNonZero:
					return (edge.WindCnt2 === 0);
				case ClipperLib.PolyFillType.pftPositive:
					return (edge.WindCnt2 <= 0);
				default:
					return (edge.WindCnt2 >= 0);
				}
			else
				switch (pft2)
				{
				case ClipperLib.PolyFillType.pftEvenOdd:
				case ClipperLib.PolyFillType.pftNonZero:
					return (edge.WindCnt2 !== 0);
				case ClipperLib.PolyFillType.pftPositive:
					return (edge.WindCnt2 > 0);
				default:
					return (edge.WindCnt2 < 0);
				}
		case ClipperLib.ClipType.ctXor:
			if (edge.WindDelta === 0)
				switch (pft2)
				{
				case ClipperLib.PolyFillType.pftEvenOdd:
				case ClipperLib.PolyFillType.pftNonZero:
					return (edge.WindCnt2 === 0);
				case ClipperLib.PolyFillType.pftPositive:
					return (edge.WindCnt2 <= 0);
				default:
					return (edge.WindCnt2 >= 0);
				}
			else
				return true;
		}
		return true;
	};

	ClipperLib.Clipper.prototype.SetWindingCount = function (edge)
	{
		var e = edge.PrevInAEL;
		//find the edge of the same polytype that immediately preceeds 'edge' in AEL
		while (e !== null && ((e.PolyTyp !== edge.PolyTyp) || (e.WindDelta === 0)))
			e = e.PrevInAEL;
		if (e === null)
		{
			var pft = (edge.PolyTyp === ClipperLib.PolyType.ptSubject ? this.m_SubjFillType : this.m_ClipFillType);
			if (edge.WindDelta === 0)
			{
				edge.WindCnt = (pft === ClipperLib.PolyFillType.pftNegative ? -1 : 1);
			}
			else
			{
				edge.WindCnt = edge.WindDelta;
			}
			edge.WindCnt2 = 0;
			e = this.m_ActiveEdges;
			//ie get ready to calc WindCnt2
		}
		else if (edge.WindDelta === 0 && this.m_ClipType !== ClipperLib.ClipType.ctUnion)
		{
			edge.WindCnt = 1;
			edge.WindCnt2 = e.WindCnt2;
			e = e.NextInAEL;
			//ie get ready to calc WindCnt2
		}
		else if (this.IsEvenOddFillType(edge))
		{
			//EvenOdd filling ...
			if (edge.WindDelta === 0)
			{
				//are we inside a subj polygon ...
				var Inside = true;
				var e2 = e.PrevInAEL;
				while (e2 !== null)
				{
					if (e2.PolyTyp === e.PolyTyp && e2.WindDelta !== 0)
						Inside = !Inside;
					e2 = e2.PrevInAEL;
				}
				edge.WindCnt = (Inside ? 0 : 1);
			}
			else
			{
				edge.WindCnt = edge.WindDelta;
			}
			edge.WindCnt2 = e.WindCnt2;
			e = e.NextInAEL;
			//ie get ready to calc WindCnt2
		}
		else
		{
			//nonZero, Positive or Negative filling ...
			if (e.WindCnt * e.WindDelta < 0)
			{
				//prev edge is 'decreasing' WindCount (WC) toward zero
				//so we're outside the previous polygon ...
				if (Math.abs(e.WindCnt) > 1)
				{
					//outside prev poly but still inside another.
					//when reversing direction of prev poly use the same WC
					if (e.WindDelta * edge.WindDelta < 0)
						edge.WindCnt = e.WindCnt;
					else
						edge.WindCnt = e.WindCnt + edge.WindDelta;
				}
				else
					edge.WindCnt = (edge.WindDelta === 0 ? 1 : edge.WindDelta);
			}
			else
			{
				//prev edge is 'increasing' WindCount (WC) away from zero
				//so we're inside the previous polygon ...
				if (edge.WindDelta === 0)
					edge.WindCnt = (e.WindCnt < 0 ? e.WindCnt - 1 : e.WindCnt + 1);
				else if (e.WindDelta * edge.WindDelta < 0)
					edge.WindCnt = e.WindCnt;
				else
					edge.WindCnt = e.WindCnt + edge.WindDelta;
			}
			edge.WindCnt2 = e.WindCnt2;
			e = e.NextInAEL;
			//ie get ready to calc WindCnt2
		}
		//update WindCnt2 ...
		if (this.IsEvenOddAltFillType(edge))
		{
			//EvenOdd filling ...
			while (e !== edge)
			{
				if (e.WindDelta !== 0)
					edge.WindCnt2 = (edge.WindCnt2 === 0 ? 1 : 0);
				e = e.NextInAEL;
			}
		}
		else
		{
			//nonZero, Positive or Negative filling ...
			while (e !== edge)
			{
				edge.WindCnt2 += e.WindDelta;
				e = e.NextInAEL;
			}
		}
	};

	ClipperLib.Clipper.prototype.AddEdgeToSEL = function (edge)
	{
		//SEL pointers in PEdge are use to build transient lists of horizontal edges.
		//However, since we don't need to worry about processing order, all additions
		//are made to the front of the list ...
		if (this.m_SortedEdges === null)
		{
			this.m_SortedEdges = edge;
			edge.PrevInSEL = null;
			edge.NextInSEL = null;
		}
		else
		{
			edge.NextInSEL = this.m_SortedEdges;
			edge.PrevInSEL = null;
			this.m_SortedEdges.PrevInSEL = edge;
			this.m_SortedEdges = edge;
		}
	};

	ClipperLib.Clipper.prototype.PopEdgeFromSEL = function (e)
	{
		//Pop edge from front of SEL (ie SEL is a FILO list)
		e.v = this.m_SortedEdges;
		if (e.v === null)
		{
			return false;
		}
		var oldE = e.v;
		this.m_SortedEdges = e.v.NextInSEL;
		if (this.m_SortedEdges !== null)
		{
			this.m_SortedEdges.PrevInSEL = null;
		}
		oldE.NextInSEL = null;
		oldE.PrevInSEL = null;
		return true;
	};

	ClipperLib.Clipper.prototype.CopyAELToSEL = function ()
	{
		var e = this.m_ActiveEdges;
		this.m_SortedEdges = e;
		while (e !== null)
		{
			e.PrevInSEL = e.PrevInAEL;
			e.NextInSEL = e.NextInAEL;
			e = e.NextInAEL;
		}
	};

	ClipperLib.Clipper.prototype.SwapPositionsInSEL = function (edge1, edge2)
	{
		if (edge1.NextInSEL === null && edge1.PrevInSEL === null)
			return;
		if (edge2.NextInSEL === null && edge2.PrevInSEL === null)
			return;
		if (edge1.NextInSEL === edge2)
		{
			var next = edge2.NextInSEL;
			if (next !== null)
				next.PrevInSEL = edge1;
			var prev = edge1.PrevInSEL;
			if (prev !== null)
				prev.NextInSEL = edge2;
			edge2.PrevInSEL = prev;
			edge2.NextInSEL = edge1;
			edge1.PrevInSEL = edge2;
			edge1.NextInSEL = next;
		}
		else if (edge2.NextInSEL === edge1)
		{
			var next = edge1.NextInSEL;
			if (next !== null)
				next.PrevInSEL = edge2;
			var prev = edge2.PrevInSEL;
			if (prev !== null)
				prev.NextInSEL = edge1;
			edge1.PrevInSEL = prev;
			edge1.NextInSEL = edge2;
			edge2.PrevInSEL = edge1;
			edge2.NextInSEL = next;
		}
		else
		{
			var next = edge1.NextInSEL;
			var prev = edge1.PrevInSEL;
			edge1.NextInSEL = edge2.NextInSEL;
			if (edge1.NextInSEL !== null)
				edge1.NextInSEL.PrevInSEL = edge1;
			edge1.PrevInSEL = edge2.PrevInSEL;
			if (edge1.PrevInSEL !== null)
				edge1.PrevInSEL.NextInSEL = edge1;
			edge2.NextInSEL = next;
			if (edge2.NextInSEL !== null)
				edge2.NextInSEL.PrevInSEL = edge2;
			edge2.PrevInSEL = prev;
			if (edge2.PrevInSEL !== null)
				edge2.PrevInSEL.NextInSEL = edge2;
		}
		if (edge1.PrevInSEL === null)
			this.m_SortedEdges = edge1;
		else if (edge2.PrevInSEL === null)
			this.m_SortedEdges = edge2;
	};

	ClipperLib.Clipper.prototype.AddLocalMaxPoly = function (e1, e2, pt)
	{
		this.AddOutPt(e1, pt);
		if (e2.WindDelta === 0) this.AddOutPt(e2, pt);
		if (e1.OutIdx === e2.OutIdx)
		{
			e1.OutIdx = -1;
			e2.OutIdx = -1;
		}
		else if (e1.OutIdx < e2.OutIdx)
			this.AppendPolygon(e1, e2);
		else
			this.AppendPolygon(e2, e1);
	};

	ClipperLib.Clipper.prototype.AddLocalMinPoly = function (e1, e2, pt)
	{
		var result;
		var e, prevE;
		if (ClipperLib.ClipperBase.IsHorizontal(e2) || (e1.Dx > e2.Dx))
		{
			result = this.AddOutPt(e1, pt);
			e2.OutIdx = e1.OutIdx;
			e1.Side = ClipperLib.EdgeSide.esLeft;
			e2.Side = ClipperLib.EdgeSide.esRight;
			e = e1;
			if (e.PrevInAEL === e2)
				prevE = e2.PrevInAEL;
			else
				prevE = e.PrevInAEL;
		}
		else
		{
			result = this.AddOutPt(e2, pt);
			e1.OutIdx = e2.OutIdx;
			e1.Side = ClipperLib.EdgeSide.esRight;
			e2.Side = ClipperLib.EdgeSide.esLeft;
			e = e2;
			if (e.PrevInAEL === e1)
				prevE = e1.PrevInAEL;
			else
				prevE = e.PrevInAEL;
		}

		if (prevE !== null && prevE.OutIdx >= 0 && prevE.Top.Y < pt.Y && e.Top.Y < pt.Y)
		{
			var xPrev = ClipperLib.Clipper.TopX(prevE, pt.Y);
			var xE = ClipperLib.Clipper.TopX(e, pt.Y);
			if ((xPrev === xE) && (e.WindDelta !== 0) && (prevE.WindDelta !== 0) && ClipperLib.ClipperBase.SlopesEqual5(new ClipperLib.IntPoint2(xPrev, pt.Y), prevE.Top, new ClipperLib.IntPoint2(xE, pt.Y), e.Top, this.m_UseFullRange))
			{
				var outPt = this.AddOutPt(prevE, pt);
				this.AddJoin(result, outPt, e.Top);
			}
		}
		return result;
	};

	ClipperLib.Clipper.prototype.AddOutPt = function (e, pt)
	{
		if (e.OutIdx < 0)
		{
			var outRec = this.CreateOutRec();
			outRec.IsOpen = (e.WindDelta === 0);
			var newOp = new ClipperLib.OutPt();
			outRec.Pts = newOp;
			newOp.Idx = outRec.Idx;
			//newOp.Pt = pt;
			newOp.Pt.X = pt.X;
			newOp.Pt.Y = pt.Y;
			if (ClipperLib.use_xyz) newOp.Pt.Z = pt.Z;
			newOp.Next = newOp;
			newOp.Prev = newOp;
			if (!outRec.IsOpen)
				this.SetHoleState(e, outRec);
			e.OutIdx = outRec.Idx;
			//nb: do this after SetZ !
			return newOp;
		}
		else
		{
			var outRec = this.m_PolyOuts[e.OutIdx];
			//OutRec.Pts is the 'Left-most' point & OutRec.Pts.Prev is the 'Right-most'
			var op = outRec.Pts;
			var ToFront = (e.Side === ClipperLib.EdgeSide.esLeft);
			if (ToFront && ClipperLib.IntPoint.op_Equality(pt, op.Pt))
				return op;
			else if (!ToFront && ClipperLib.IntPoint.op_Equality(pt, op.Prev.Pt))
				return op.Prev;
			var newOp = new ClipperLib.OutPt();
			newOp.Idx = outRec.Idx;
			//newOp.Pt = pt;
			newOp.Pt.X = pt.X;
			newOp.Pt.Y = pt.Y;
			if (ClipperLib.use_xyz) newOp.Pt.Z = pt.Z;
			newOp.Next = op;
			newOp.Prev = op.Prev;
			newOp.Prev.Next = newOp;
			op.Prev = newOp;
			if (ToFront)
				outRec.Pts = newOp;
			return newOp;
		}
	};

	ClipperLib.Clipper.prototype.GetLastOutPt = function (e)
	{
		var outRec = this.m_PolyOuts[e.OutIdx];
		if (e.Side === ClipperLib.EdgeSide.esLeft)
		{
			return outRec.Pts;
		}
		else
		{
			return outRec.Pts.Prev;
		}
	};

	ClipperLib.Clipper.prototype.SwapPoints = function (pt1, pt2)
	{
		var tmp = new ClipperLib.IntPoint1(pt1.Value);
		//pt1.Value = pt2.Value;
		pt1.Value.X = pt2.Value.X;
		pt1.Value.Y = pt2.Value.Y;
		if (ClipperLib.use_xyz) pt1.Value.Z = pt2.Value.Z;
		//pt2.Value = tmp;
		pt2.Value.X = tmp.X;
		pt2.Value.Y = tmp.Y;
		if (ClipperLib.use_xyz) pt2.Value.Z = tmp.Z;
	};

	ClipperLib.Clipper.prototype.HorzSegmentsOverlap = function (seg1a, seg1b, seg2a, seg2b)
	{
		var tmp;
		if (seg1a > seg1b)
		{
			tmp = seg1a;
			seg1a = seg1b;
			seg1b = tmp;
		}
		if (seg2a > seg2b)
		{
			tmp = seg2a;
			seg2a = seg2b;
			seg2b = tmp;
		}
		return (seg1a < seg2b) && (seg2a < seg1b);
	}

	ClipperLib.Clipper.prototype.SetHoleState = function (e, outRec)
	{
		var e2 = e.PrevInAEL;
		var eTmp = null;
		while (e2 !== null)
		{
			if (e2.OutIdx >= 0 && e2.WindDelta !== 0)
			{
				if (eTmp === null)
					eTmp = e2;
				else if (eTmp.OutIdx === e2.OutIdx)
					eTmp = null; //paired
			}
			e2 = e2.PrevInAEL;
		}

		if (eTmp === null)
		{
			outRec.FirstLeft = null;
			outRec.IsHole = false;
		}
		else
		{
			outRec.FirstLeft = this.m_PolyOuts[eTmp.OutIdx];
			outRec.IsHole = !outRec.FirstLeft.IsHole;
		}
	};

	ClipperLib.Clipper.prototype.GetDx = function (pt1, pt2)
	{
		if (pt1.Y === pt2.Y)
			return ClipperLib.ClipperBase.horizontal;
		else
			return (pt2.X - pt1.X) / (pt2.Y - pt1.Y);
	};

	ClipperLib.Clipper.prototype.FirstIsBottomPt = function (btmPt1, btmPt2)
	{
		var p = btmPt1.Prev;
		while ((ClipperLib.IntPoint.op_Equality(p.Pt, btmPt1.Pt)) && (p !== btmPt1))
			p = p.Prev;
		var dx1p = Math.abs(this.GetDx(btmPt1.Pt, p.Pt));
		p = btmPt1.Next;
		while ((ClipperLib.IntPoint.op_Equality(p.Pt, btmPt1.Pt)) && (p !== btmPt1))
			p = p.Next;
		var dx1n = Math.abs(this.GetDx(btmPt1.Pt, p.Pt));
		p = btmPt2.Prev;
		while ((ClipperLib.IntPoint.op_Equality(p.Pt, btmPt2.Pt)) && (p !== btmPt2))
			p = p.Prev;
		var dx2p = Math.abs(this.GetDx(btmPt2.Pt, p.Pt));
		p = btmPt2.Next;
		while ((ClipperLib.IntPoint.op_Equality(p.Pt, btmPt2.Pt)) && (p !== btmPt2))
			p = p.Next;
		var dx2n = Math.abs(this.GetDx(btmPt2.Pt, p.Pt));

		if (Math.max(dx1p, dx1n) === Math.max(dx2p, dx2n) && Math.min(dx1p, dx1n) === Math.min(dx2p, dx2n))
		{
			return this.Area(btmPt1) > 0; //if otherwise identical use orientation
		}
		else
		{
			return (dx1p >= dx2p && dx1p >= dx2n) || (dx1n >= dx2p && dx1n >= dx2n);
		}
	};

	ClipperLib.Clipper.prototype.GetBottomPt = function (pp)
	{
		var dups = null;
		var p = pp.Next;
		while (p !== pp)
		{
			if (p.Pt.Y > pp.Pt.Y)
			{
				pp = p;
				dups = null;
			}
			else if (p.Pt.Y === pp.Pt.Y && p.Pt.X <= pp.Pt.X)
			{
				if (p.Pt.X < pp.Pt.X)
				{
					dups = null;
					pp = p;
				}
				else
				{
					if (p.Next !== pp && p.Prev !== pp)
						dups = p;
				}
			}
			p = p.Next;
		}
		if (dups !== null)
		{
			//there appears to be at least 2 vertices at bottomPt so ...
			while (dups !== p)
			{
				if (!this.FirstIsBottomPt(p, dups))
					pp = dups;
				dups = dups.Next;
				while (ClipperLib.IntPoint.op_Inequality(dups.Pt, pp.Pt))
					dups = dups.Next;
			}
		}
		return pp;
	};

	ClipperLib.Clipper.prototype.GetLowermostRec = function (outRec1, outRec2)
	{
		//work out which polygon fragment has the correct hole state ...
		if (outRec1.BottomPt === null)
			outRec1.BottomPt = this.GetBottomPt(outRec1.Pts);
		if (outRec2.BottomPt === null)
			outRec2.BottomPt = this.GetBottomPt(outRec2.Pts);
		var bPt1 = outRec1.BottomPt;
		var bPt2 = outRec2.BottomPt;
		if (bPt1.Pt.Y > bPt2.Pt.Y)
			return outRec1;
		else if (bPt1.Pt.Y < bPt2.Pt.Y)
			return outRec2;
		else if (bPt1.Pt.X < bPt2.Pt.X)
			return outRec1;
		else if (bPt1.Pt.X > bPt2.Pt.X)
			return outRec2;
		else if (bPt1.Next === bPt1)
			return outRec2;
		else if (bPt2.Next === bPt2)
			return outRec1;
		else if (this.FirstIsBottomPt(bPt1, bPt2))
			return outRec1;
		else
			return outRec2;
	};

	ClipperLib.Clipper.prototype.OutRec1RightOfOutRec2 = function (outRec1, outRec2)
	{
		do {
			outRec1 = outRec1.FirstLeft;
			if (outRec1 === outRec2)
				return true;
		}
		while (outRec1 !== null)
		return false;
	};

	ClipperLib.Clipper.prototype.GetOutRec = function (idx)
	{
		var outrec = this.m_PolyOuts[idx];
		while (outrec !== this.m_PolyOuts[outrec.Idx])
			outrec = this.m_PolyOuts[outrec.Idx];
		return outrec;
	};

	ClipperLib.Clipper.prototype.AppendPolygon = function (e1, e2)
	{
		//get the start and ends of both output polygons ...
		var outRec1 = this.m_PolyOuts[e1.OutIdx];
		var outRec2 = this.m_PolyOuts[e2.OutIdx];
		var holeStateRec;
		if (this.OutRec1RightOfOutRec2(outRec1, outRec2))
			holeStateRec = outRec2;
		else if (this.OutRec1RightOfOutRec2(outRec2, outRec1))
			holeStateRec = outRec1;
		else
			holeStateRec = this.GetLowermostRec(outRec1, outRec2);

		//get the start and ends of both output polygons and
		//join E2 poly onto E1 poly and delete pointers to E2 ...

		var p1_lft = outRec1.Pts;
		var p1_rt = p1_lft.Prev;
		var p2_lft = outRec2.Pts;
		var p2_rt = p2_lft.Prev;
		//join e2 poly onto e1 poly and delete pointers to e2 ...
		if (e1.Side === ClipperLib.EdgeSide.esLeft)
		{
			if (e2.Side === ClipperLib.EdgeSide.esLeft)
			{
				//z y x a b c
				this.ReversePolyPtLinks(p2_lft);
				p2_lft.Next = p1_lft;
				p1_lft.Prev = p2_lft;
				p1_rt.Next = p2_rt;
				p2_rt.Prev = p1_rt;
				outRec1.Pts = p2_rt;
			}
			else
			{
				//x y z a b c
				p2_rt.Next = p1_lft;
				p1_lft.Prev = p2_rt;
				p2_lft.Prev = p1_rt;
				p1_rt.Next = p2_lft;
				outRec1.Pts = p2_lft;
			}
		}
		else
		{
			if (e2.Side === ClipperLib.EdgeSide.esRight)
			{
				//a b c z y x
				this.ReversePolyPtLinks(p2_lft);
				p1_rt.Next = p2_rt;
				p2_rt.Prev = p1_rt;
				p2_lft.Next = p1_lft;
				p1_lft.Prev = p2_lft;
			}
			else
			{
				//a b c x y z
				p1_rt.Next = p2_lft;
				p2_lft.Prev = p1_rt;
				p1_lft.Prev = p2_rt;
				p2_rt.Next = p1_lft;
			}
		}
		outRec1.BottomPt = null;
		if (holeStateRec === outRec2)
		{
			if (outRec2.FirstLeft !== outRec1)
				outRec1.FirstLeft = outRec2.FirstLeft;
			outRec1.IsHole = outRec2.IsHole;
		}
		outRec2.Pts = null;
		outRec2.BottomPt = null;
		outRec2.FirstLeft = outRec1;
		var OKIdx = e1.OutIdx;
		var ObsoleteIdx = e2.OutIdx;
		e1.OutIdx = -1;
		//nb: safe because we only get here via AddLocalMaxPoly
		e2.OutIdx = -1;
		var e = this.m_ActiveEdges;
		while (e !== null)
		{
			if (e.OutIdx === ObsoleteIdx)
			{
				e.OutIdx = OKIdx;
				e.Side = e1.Side;
				break;
			}
			e = e.NextInAEL;
		}
		outRec2.Idx = outRec1.Idx;
	};

	ClipperLib.Clipper.prototype.ReversePolyPtLinks = function (pp)
	{
		if (pp === null)
			return;
		var pp1;
		var pp2;
		pp1 = pp;
		do {
			pp2 = pp1.Next;
			pp1.Next = pp1.Prev;
			pp1.Prev = pp2;
			pp1 = pp2;
		}
		while (pp1 !== pp)
	};

	ClipperLib.Clipper.SwapSides = function (edge1, edge2)
	{
		var side = edge1.Side;
		edge1.Side = edge2.Side;
		edge2.Side = side;
	};

	ClipperLib.Clipper.SwapPolyIndexes = function (edge1, edge2)
	{
		var outIdx = edge1.OutIdx;
		edge1.OutIdx = edge2.OutIdx;
		edge2.OutIdx = outIdx;
	};

	ClipperLib.Clipper.prototype.IntersectEdges = function (e1, e2, pt)
	{
		//e1 will be to the left of e2 BELOW the intersection. Therefore e1 is before
		//e2 in AEL except when e1 is being inserted at the intersection point ...
		var e1Contributing = (e1.OutIdx >= 0);
		var e2Contributing = (e2.OutIdx >= 0);

		if (ClipperLib.use_xyz)
			this.SetZ(pt, e1, e2);

		if (ClipperLib.use_lines)
		{
			//if either edge is on an OPEN path ...
			if (e1.WindDelta === 0 || e2.WindDelta === 0)
			{
				//ignore subject-subject open path intersections UNLESS they
				//are both open paths, AND they are both 'contributing maximas' ...
				if (e1.WindDelta === 0 && e2.WindDelta === 0) return;
				//if intersecting a subj line with a subj poly ...
				else if (e1.PolyTyp === e2.PolyTyp &&
					e1.WindDelta !== e2.WindDelta && this.m_ClipType === ClipperLib.ClipType.ctUnion)
				{
					if (e1.WindDelta === 0)
					{
						if (e2Contributing)
						{
							this.AddOutPt(e1, pt);
							if (e1Contributing)
								e1.OutIdx = -1;
						}
					}
					else
					{
						if (e1Contributing)
						{
							this.AddOutPt(e2, pt);
							if (e2Contributing)
								e2.OutIdx = -1;
						}
					}
				}
				else if (e1.PolyTyp !== e2.PolyTyp)
				{
					if ((e1.WindDelta === 0) && Math.abs(e2.WindCnt) === 1 &&
						(this.m_ClipType !== ClipperLib.ClipType.ctUnion || e2.WindCnt2 === 0))
					{
						this.AddOutPt(e1, pt);
						if (e1Contributing)
							e1.OutIdx = -1;
					}
					else if ((e2.WindDelta === 0) && (Math.abs(e1.WindCnt) === 1) &&
						(this.m_ClipType !== ClipperLib.ClipType.ctUnion || e1.WindCnt2 === 0))
					{
						this.AddOutPt(e2, pt);
						if (e2Contributing)
							e2.OutIdx = -1;
					}
				}
				return;
			}
		}
		//update winding counts...
		//assumes that e1 will be to the Right of e2 ABOVE the intersection
		if (e1.PolyTyp === e2.PolyTyp)
		{
			if (this.IsEvenOddFillType(e1))
			{
				var oldE1WindCnt = e1.WindCnt;
				e1.WindCnt = e2.WindCnt;
				e2.WindCnt = oldE1WindCnt;
			}
			else
			{
				if (e1.WindCnt + e2.WindDelta === 0)
					e1.WindCnt = -e1.WindCnt;
				else
					e1.WindCnt += e2.WindDelta;
				if (e2.WindCnt - e1.WindDelta === 0)
					e2.WindCnt = -e2.WindCnt;
				else
					e2.WindCnt -= e1.WindDelta;
			}
		}
		else
		{
			if (!this.IsEvenOddFillType(e2))
				e1.WindCnt2 += e2.WindDelta;
			else
				e1.WindCnt2 = (e1.WindCnt2 === 0) ? 1 : 0;
			if (!this.IsEvenOddFillType(e1))
				e2.WindCnt2 -= e1.WindDelta;
			else
				e2.WindCnt2 = (e2.WindCnt2 === 0) ? 1 : 0;
		}
		var e1FillType, e2FillType, e1FillType2, e2FillType2;
		if (e1.PolyTyp === ClipperLib.PolyType.ptSubject)
		{
			e1FillType = this.m_SubjFillType;
			e1FillType2 = this.m_ClipFillType;
		}
		else
		{
			e1FillType = this.m_ClipFillType;
			e1FillType2 = this.m_SubjFillType;
		}
		if (e2.PolyTyp === ClipperLib.PolyType.ptSubject)
		{
			e2FillType = this.m_SubjFillType;
			e2FillType2 = this.m_ClipFillType;
		}
		else
		{
			e2FillType = this.m_ClipFillType;
			e2FillType2 = this.m_SubjFillType;
		}
		var e1Wc, e2Wc;
		switch (e1FillType)
		{
		case ClipperLib.PolyFillType.pftPositive:
			e1Wc = e1.WindCnt;
			break;
		case ClipperLib.PolyFillType.pftNegative:
			e1Wc = -e1.WindCnt;
			break;
		default:
			e1Wc = Math.abs(e1.WindCnt);
			break;
		}
		switch (e2FillType)
		{
		case ClipperLib.PolyFillType.pftPositive:
			e2Wc = e2.WindCnt;
			break;
		case ClipperLib.PolyFillType.pftNegative:
			e2Wc = -e2.WindCnt;
			break;
		default:
			e2Wc = Math.abs(e2.WindCnt);
			break;
		}
		if (e1Contributing && e2Contributing)
		{
			if ((e1Wc !== 0 && e1Wc !== 1) || (e2Wc !== 0 && e2Wc !== 1) ||
				(e1.PolyTyp !== e2.PolyTyp && this.m_ClipType !== ClipperLib.ClipType.ctXor))
			{
				this.AddLocalMaxPoly(e1, e2, pt);
			}
			else
			{
				this.AddOutPt(e1, pt);
				this.AddOutPt(e2, pt);
				ClipperLib.Clipper.SwapSides(e1, e2);
				ClipperLib.Clipper.SwapPolyIndexes(e1, e2);
			}
		}
		else if (e1Contributing)
		{
			if (e2Wc === 0 || e2Wc === 1)
			{
				this.AddOutPt(e1, pt);
				ClipperLib.Clipper.SwapSides(e1, e2);
				ClipperLib.Clipper.SwapPolyIndexes(e1, e2);
			}
		}
		else if (e2Contributing)
		{
			if (e1Wc === 0 || e1Wc === 1)
			{
				this.AddOutPt(e2, pt);
				ClipperLib.Clipper.SwapSides(e1, e2);
				ClipperLib.Clipper.SwapPolyIndexes(e1, e2);
			}
		}
		else if ((e1Wc === 0 || e1Wc === 1) && (e2Wc === 0 || e2Wc === 1))
		{
			//neither edge is currently contributing ...
			var e1Wc2, e2Wc2;
			switch (e1FillType2)
			{
			case ClipperLib.PolyFillType.pftPositive:
				e1Wc2 = e1.WindCnt2;
				break;
			case ClipperLib.PolyFillType.pftNegative:
				e1Wc2 = -e1.WindCnt2;
				break;
			default:
				e1Wc2 = Math.abs(e1.WindCnt2);
				break;
			}
			switch (e2FillType2)
			{
			case ClipperLib.PolyFillType.pftPositive:
				e2Wc2 = e2.WindCnt2;
				break;
			case ClipperLib.PolyFillType.pftNegative:
				e2Wc2 = -e2.WindCnt2;
				break;
			default:
				e2Wc2 = Math.abs(e2.WindCnt2);
				break;
			}
			if (e1.PolyTyp !== e2.PolyTyp)
			{
				this.AddLocalMinPoly(e1, e2, pt);
			}
			else if (e1Wc === 1 && e2Wc === 1)
				switch (this.m_ClipType)
				{
				case ClipperLib.ClipType.ctIntersection:
					if (e1Wc2 > 0 && e2Wc2 > 0)
						this.AddLocalMinPoly(e1, e2, pt);
					break;
				case ClipperLib.ClipType.ctUnion:
					if (e1Wc2 <= 0 && e2Wc2 <= 0)
						this.AddLocalMinPoly(e1, e2, pt);
					break;
				case ClipperLib.ClipType.ctDifference:
					if (((e1.PolyTyp === ClipperLib.PolyType.ptClip) && (e1Wc2 > 0) && (e2Wc2 > 0)) ||
						((e1.PolyTyp === ClipperLib.PolyType.ptSubject) && (e1Wc2 <= 0) && (e2Wc2 <= 0)))
						this.AddLocalMinPoly(e1, e2, pt);
					break;
				case ClipperLib.ClipType.ctXor:
					this.AddLocalMinPoly(e1, e2, pt);
					break;
				}
			else
				ClipperLib.Clipper.SwapSides(e1, e2);
		}
	};

	ClipperLib.Clipper.prototype.DeleteFromSEL = function (e)
	{
		var SelPrev = e.PrevInSEL;
		var SelNext = e.NextInSEL;
		if (SelPrev === null && SelNext === null && (e !== this.m_SortedEdges))
			return;
		//already deleted
		if (SelPrev !== null)
			SelPrev.NextInSEL = SelNext;
		else
			this.m_SortedEdges = SelNext;
		if (SelNext !== null)
			SelNext.PrevInSEL = SelPrev;
		e.NextInSEL = null;
		e.PrevInSEL = null;
	};

	ClipperLib.Clipper.prototype.ProcessHorizontals = function ()
	{
		var horzEdge = {}; //m_SortedEdges;
		while (this.PopEdgeFromSEL(horzEdge))
		{
			this.ProcessHorizontal(horzEdge.v);
		}
	};

	ClipperLib.Clipper.prototype.GetHorzDirection = function (HorzEdge, $var)
	{
		if (HorzEdge.Bot.X < HorzEdge.Top.X)
		{
			$var.Left = HorzEdge.Bot.X;
			$var.Right = HorzEdge.Top.X;
			$var.Dir = ClipperLib.Direction.dLeftToRight;
		}
		else
		{
			$var.Left = HorzEdge.Top.X;
			$var.Right = HorzEdge.Bot.X;
			$var.Dir = ClipperLib.Direction.dRightToLeft;
		}
	};

	ClipperLib.Clipper.prototype.ProcessHorizontal = function (horzEdge)
	{
		var $var = {
			Dir: null,
			Left: null,
			Right: null
		};

		this.GetHorzDirection(horzEdge, $var);
		var dir = $var.Dir;
		var horzLeft = $var.Left;
		var horzRight = $var.Right;

		var IsOpen = horzEdge.WindDelta === 0;

		var eLastHorz = horzEdge,
			eMaxPair = null;
		while (eLastHorz.NextInLML !== null && ClipperLib.ClipperBase.IsHorizontal(eLastHorz.NextInLML))
			eLastHorz = eLastHorz.NextInLML;
		if (eLastHorz.NextInLML === null)
			eMaxPair = this.GetMaximaPair(eLastHorz);

		var currMax = this.m_Maxima;
		if (currMax !== null)
		{
			//get the first maxima in range (X) ...
			if (dir === ClipperLib.Direction.dLeftToRight)
			{
				while (currMax !== null && currMax.X <= horzEdge.Bot.X)
				{
					currMax = currMax.Next;
				}
				if (currMax !== null && currMax.X >= eLastHorz.Top.X)
				{
					currMax = null;
				}
			}
			else
			{
				while (currMax.Next !== null && currMax.Next.X < horzEdge.Bot.X)
				{
					currMax = currMax.Next;
				}
				if (currMax.X <= eLastHorz.Top.X)
				{
					currMax = null;
				}
			}
		}
		var op1 = null;
		for (;;) //loop through consec. horizontal edges
		{
			var IsLastHorz = (horzEdge === eLastHorz);
			var e = this.GetNextInAEL(horzEdge, dir);
			while (e !== null)
			{
				//this code block inserts extra coords into horizontal edges (in output
				//polygons) whereever maxima touch these horizontal edges. This helps
				//'simplifying' polygons (ie if the Simplify property is set).
				if (currMax !== null)
				{
					if (dir === ClipperLib.Direction.dLeftToRight)
					{
						while (currMax !== null && currMax.X < e.Curr.X)
						{
							if (horzEdge.OutIdx >= 0 && !IsOpen)
							{
								this.AddOutPt(horzEdge, new ClipperLib.IntPoint2(currMax.X, horzEdge.Bot.Y));
							}
							currMax = currMax.Next;
						}
					}
					else
					{
						while (currMax !== null && currMax.X > e.Curr.X)
						{
							if (horzEdge.OutIdx >= 0 && !IsOpen)
							{
								this.AddOutPt(horzEdge, new ClipperLib.IntPoint2(currMax.X, horzEdge.Bot.Y));
							}
							currMax = currMax.Prev;
						}
					}
				}

				if ((dir === ClipperLib.Direction.dLeftToRight && e.Curr.X > horzRight) || (dir === ClipperLib.Direction.dRightToLeft && e.Curr.X < horzLeft))
				{
					break;
				}

				//Also break if we've got to the end of an intermediate horizontal edge ...
				//nb: Smaller Dx's are to the right of larger Dx's ABOVE the horizontal.
				if (e.Curr.X === horzEdge.Top.X && horzEdge.NextInLML !== null && e.Dx < horzEdge.NextInLML.Dx)
					break;

				if (horzEdge.OutIdx >= 0 && !IsOpen) //note: may be done multiple times
				{
					if (ClipperLib.use_xyz)
					{
						if (dir === ClipperLib.Direction.dLeftToRight)
							this.SetZ(e.Curr, horzEdge, e);
						else this.SetZ(e.Curr, e, horzEdge);
					}

					op1 = this.AddOutPt(horzEdge, e.Curr);
					var eNextHorz = this.m_SortedEdges;
					while (eNextHorz !== null)
					{
						if (eNextHorz.OutIdx >= 0 && this.HorzSegmentsOverlap(horzEdge.Bot.X, horzEdge.Top.X, eNextHorz.Bot.X, eNextHorz.Top.X))
						{
							var op2 = this.GetLastOutPt(eNextHorz);
							this.AddJoin(op2, op1, eNextHorz.Top);
						}
						eNextHorz = eNextHorz.NextInSEL;
					}
					this.AddGhostJoin(op1, horzEdge.Bot);
				}

				//OK, so far we're still in range of the horizontal Edge  but make sure
				//we're at the last of consec. horizontals when matching with eMaxPair
				if (e === eMaxPair && IsLastHorz)
				{
					if (horzEdge.OutIdx >= 0)
					{
						this.AddLocalMaxPoly(horzEdge, eMaxPair, horzEdge.Top);
					}
					this.DeleteFromAEL(horzEdge);
					this.DeleteFromAEL(eMaxPair);
					return;
				}

				if (dir === ClipperLib.Direction.dLeftToRight)
				{
					var Pt = new ClipperLib.IntPoint2(e.Curr.X, horzEdge.Curr.Y);
					this.IntersectEdges(horzEdge, e, Pt);
				}
				else
				{
					var Pt = new ClipperLib.IntPoint2(e.Curr.X, horzEdge.Curr.Y);
					this.IntersectEdges(e, horzEdge, Pt);
				}
				var eNext = this.GetNextInAEL(e, dir);
				this.SwapPositionsInAEL(horzEdge, e);
				e = eNext;
			} //end while(e !== null)

			//Break out of loop if HorzEdge.NextInLML is not also horizontal ...
			if (horzEdge.NextInLML === null || !ClipperLib.ClipperBase.IsHorizontal(horzEdge.NextInLML))
			{
				break;
			}

			horzEdge = this.UpdateEdgeIntoAEL(horzEdge);
			if (horzEdge.OutIdx >= 0)
			{
				this.AddOutPt(horzEdge, horzEdge.Bot);
			}

			$var = {
				Dir: dir,
				Left: horzLeft,
				Right: horzRight
			};

			this.GetHorzDirection(horzEdge, $var);
			dir = $var.Dir;
			horzLeft = $var.Left;
			horzRight = $var.Right;

		} //end for (;;)

		if (horzEdge.OutIdx >= 0 && op1 === null)
		{
			op1 = this.GetLastOutPt(horzEdge);
			var eNextHorz = this.m_SortedEdges;
			while (eNextHorz !== null)
			{
				if (eNextHorz.OutIdx >= 0 && this.HorzSegmentsOverlap(horzEdge.Bot.X, horzEdge.Top.X, eNextHorz.Bot.X, eNextHorz.Top.X))
				{
					var op2 = this.GetLastOutPt(eNextHorz);
					this.AddJoin(op2, op1, eNextHorz.Top);
				}
				eNextHorz = eNextHorz.NextInSEL;
			}
			this.AddGhostJoin(op1, horzEdge.Top);
		}

		if (horzEdge.NextInLML !== null)
		{
			if (horzEdge.OutIdx >= 0)
			{
				op1 = this.AddOutPt(horzEdge, horzEdge.Top);

				horzEdge = this.UpdateEdgeIntoAEL(horzEdge);
				if (horzEdge.WindDelta === 0)
				{
					return;
				}
				//nb: HorzEdge is no longer horizontal here
				var ePrev = horzEdge.PrevInAEL;
				var eNext = horzEdge.NextInAEL;
				if (ePrev !== null && ePrev.Curr.X === horzEdge.Bot.X && ePrev.Curr.Y === horzEdge.Bot.Y && ePrev.WindDelta === 0 && (ePrev.OutIdx >= 0 && ePrev.Curr.Y > ePrev.Top.Y && ClipperLib.ClipperBase.SlopesEqual3(horzEdge, ePrev, this.m_UseFullRange)))
				{
					var op2 = this.AddOutPt(ePrev, horzEdge.Bot);
					this.AddJoin(op1, op2, horzEdge.Top);
				}
				else if (eNext !== null && eNext.Curr.X === horzEdge.Bot.X && eNext.Curr.Y === horzEdge.Bot.Y && eNext.WindDelta !== 0 && eNext.OutIdx >= 0 && eNext.Curr.Y > eNext.Top.Y && ClipperLib.ClipperBase.SlopesEqual3(horzEdge, eNext, this.m_UseFullRange))
				{
					var op2 = this.AddOutPt(eNext, horzEdge.Bot);
					this.AddJoin(op1, op2, horzEdge.Top);
				}
			}
			else
			{
				horzEdge = this.UpdateEdgeIntoAEL(horzEdge);
			}
		}
		else
		{
			if (horzEdge.OutIdx >= 0)
			{
				this.AddOutPt(horzEdge, horzEdge.Top);
			}
			this.DeleteFromAEL(horzEdge);
		}
	};

	ClipperLib.Clipper.prototype.GetNextInAEL = function (e, Direction)
	{
		return Direction === ClipperLib.Direction.dLeftToRight ? e.NextInAEL : e.PrevInAEL;
	};

	ClipperLib.Clipper.prototype.IsMinima = function (e)
	{
		return e !== null && (e.Prev.NextInLML !== e) && (e.Next.NextInLML !== e);
	};

	ClipperLib.Clipper.prototype.IsMaxima = function (e, Y)
	{
		return (e !== null && e.Top.Y === Y && e.NextInLML === null);
	};

	ClipperLib.Clipper.prototype.IsIntermediate = function (e, Y)
	{
		return (e.Top.Y === Y && e.NextInLML !== null);
	};

	ClipperLib.Clipper.prototype.GetMaximaPair = function (e)
	{
		if ((ClipperLib.IntPoint.op_Equality(e.Next.Top, e.Top)) && e.Next.NextInLML === null)
		{
			return e.Next;
		}
		else
		{
			if ((ClipperLib.IntPoint.op_Equality(e.Prev.Top, e.Top)) && e.Prev.NextInLML === null)
			{
				return e.Prev;
			}
			else
			{
				return null;
			}
		}
	};

	ClipperLib.Clipper.prototype.GetMaximaPairEx = function (e)
	{
		//as above but returns null if MaxPair isn't in AEL (unless it's horizontal)
		var result = this.GetMaximaPair(e);
		if (result === null || result.OutIdx === ClipperLib.ClipperBase.Skip ||
			((result.NextInAEL === result.PrevInAEL) && !ClipperLib.ClipperBase.IsHorizontal(result)))
		{
			return null;
		}
		return result;
	};

	ClipperLib.Clipper.prototype.ProcessIntersections = function (topY)
	{
		if (this.m_ActiveEdges === null)
			return true;
		try
		{
			this.BuildIntersectList(topY);
			if (this.m_IntersectList.length === 0)
				return true;
			if (this.m_IntersectList.length === 1 || this.FixupIntersectionOrder())
				this.ProcessIntersectList();
			else
				return false;
		}
		catch ($$e2)
		{
			this.m_SortedEdges = null;
			this.m_IntersectList.length = 0;
			ClipperLib.Error("ProcessIntersections error");
		}
		this.m_SortedEdges = null;
		return true;
	};

	ClipperLib.Clipper.prototype.BuildIntersectList = function (topY)
	{
		if (this.m_ActiveEdges === null)
			return;
		//prepare for sorting ...
		var e = this.m_ActiveEdges;
		//console.log(JSON.stringify(JSON.decycle( e )));
		this.m_SortedEdges = e;
		while (e !== null)
		{
			e.PrevInSEL = e.PrevInAEL;
			e.NextInSEL = e.NextInAEL;
			e.Curr.X = ClipperLib.Clipper.TopX(e, topY);
			e = e.NextInAEL;
		}
		//bubblesort ...
		var isModified = true;
		while (isModified && this.m_SortedEdges !== null)
		{
			isModified = false;
			e = this.m_SortedEdges;
			while (e.NextInSEL !== null)
			{
				var eNext = e.NextInSEL;
				var pt = new ClipperLib.IntPoint0();
				//console.log("e.Curr.X: " + e.Curr.X + " eNext.Curr.X" + eNext.Curr.X);
				if (e.Curr.X > eNext.Curr.X)
				{
					this.IntersectPoint(e, eNext, pt);
					if (pt.Y < topY)
					{
						pt = new ClipperLib.IntPoint2(ClipperLib.Clipper.TopX(e, topY), topY);
					}
					var newNode = new ClipperLib.IntersectNode();
					newNode.Edge1 = e;
					newNode.Edge2 = eNext;
					//newNode.Pt = pt;
					newNode.Pt.X = pt.X;
					newNode.Pt.Y = pt.Y;
					if (ClipperLib.use_xyz) newNode.Pt.Z = pt.Z;
					this.m_IntersectList.push(newNode);
					this.SwapPositionsInSEL(e, eNext);
					isModified = true;
				}
				else
					e = eNext;
			}
			if (e.PrevInSEL !== null)
				e.PrevInSEL.NextInSEL = null;
			else
				break;
		}
		this.m_SortedEdges = null;
	};

	ClipperLib.Clipper.prototype.EdgesAdjacent = function (inode)
	{
		return (inode.Edge1.NextInSEL === inode.Edge2) || (inode.Edge1.PrevInSEL === inode.Edge2);
	};

	ClipperLib.Clipper.IntersectNodeSort = function (node1, node2)
	{
		//the following typecast is safe because the differences in Pt.Y will
		//be limited to the height of the scanbeam.
		return (node2.Pt.Y - node1.Pt.Y);
	};

	ClipperLib.Clipper.prototype.FixupIntersectionOrder = function ()
	{
		//pre-condition: intersections are sorted bottom-most first.
		//Now it's crucial that intersections are made only between adjacent edges,
		//so to ensure this the order of intersections may need adjusting ...
		this.m_IntersectList.sort(this.m_IntersectNodeComparer);
		this.CopyAELToSEL();
		var cnt = this.m_IntersectList.length;
		for (var i = 0; i < cnt; i++)
		{
			if (!this.EdgesAdjacent(this.m_IntersectList[i]))
			{
				var j = i + 1;
				while (j < cnt && !this.EdgesAdjacent(this.m_IntersectList[j]))
					j++;
				if (j === cnt)
					return false;
				var tmp = this.m_IntersectList[i];
				this.m_IntersectList[i] = this.m_IntersectList[j];
				this.m_IntersectList[j] = tmp;
			}
			this.SwapPositionsInSEL(this.m_IntersectList[i].Edge1, this.m_IntersectList[i].Edge2);
		}
		return true;
	};

	ClipperLib.Clipper.prototype.ProcessIntersectList = function ()
	{
		for (var i = 0, ilen = this.m_IntersectList.length; i < ilen; i++)
		{
			var iNode = this.m_IntersectList[i];
			this.IntersectEdges(iNode.Edge1, iNode.Edge2, iNode.Pt);
			this.SwapPositionsInAEL(iNode.Edge1, iNode.Edge2);
		}
		this.m_IntersectList.length = 0;
	};

	/*
	--------------------------------
	Round speedtest: http://jsperf.com/fastest-round
	--------------------------------
	*/
	var R1 = function (a)
	{
		return a < 0 ? Math.ceil(a - 0.5) : Math.round(a)
	};

	var R2 = function (a)
	{
		return a < 0 ? Math.ceil(a - 0.5) : Math.floor(a + 0.5)
	};

	var R3 = function (a)
	{
		return a < 0 ? -Math.round(Math.abs(a)) : Math.round(a)
	};

	var R4 = function (a)
	{
		if (a < 0)
		{
			a -= 0.5;
			return a < -2147483648 ? Math.ceil(a) : a | 0;
		}
		else
		{
			a += 0.5;
			return a > 2147483647 ? Math.floor(a) : a | 0;
		}
	};

	if (browser.msie) ClipperLib.Clipper.Round = R1;
	else if (browser.chromium) ClipperLib.Clipper.Round = R3;
	else if (browser.safari) ClipperLib.Clipper.Round = R4;
	else ClipperLib.Clipper.Round = R2; // eg. browser.chrome || browser.firefox || browser.opera
	ClipperLib.Clipper.TopX = function (edge, currentY)
	{
		//if (edge.Bot == edge.Curr) alert ("edge.Bot = edge.Curr");
		//if (edge.Bot == edge.Top) alert ("edge.Bot = edge.Top");
		if (currentY === edge.Top.Y)
			return edge.Top.X;
		return edge.Bot.X + ClipperLib.Clipper.Round(edge.Dx * (currentY - edge.Bot.Y));
	};

	ClipperLib.Clipper.prototype.IntersectPoint = function (edge1, edge2, ip)
	{
		ip.X = 0;
		ip.Y = 0;
		var b1, b2;
		//nb: with very large coordinate values, it's possible for SlopesEqual() to
		//return false but for the edge.Dx value be equal due to double precision rounding.
		if (edge1.Dx === edge2.Dx)
		{
			ip.Y = edge1.Curr.Y;
			ip.X = ClipperLib.Clipper.TopX(edge1, ip.Y);
			return;
		}
		if (edge1.Delta.X === 0)
		{
			ip.X = edge1.Bot.X;
			if (ClipperLib.ClipperBase.IsHorizontal(edge2))
			{
				ip.Y = edge2.Bot.Y;
			}
			else
			{
				b2 = edge2.Bot.Y - (edge2.Bot.X / edge2.Dx);
				ip.Y = ClipperLib.Clipper.Round(ip.X / edge2.Dx + b2);
			}
		}
		else if (edge2.Delta.X === 0)
		{
			ip.X = edge2.Bot.X;
			if (ClipperLib.ClipperBase.IsHorizontal(edge1))
			{
				ip.Y = edge1.Bot.Y;
			}
			else
			{
				b1 = edge1.Bot.Y - (edge1.Bot.X / edge1.Dx);
				ip.Y = ClipperLib.Clipper.Round(ip.X / edge1.Dx + b1);
			}
		}
		else
		{
			b1 = edge1.Bot.X - edge1.Bot.Y * edge1.Dx;
			b2 = edge2.Bot.X - edge2.Bot.Y * edge2.Dx;
			var q = (b2 - b1) / (edge1.Dx - edge2.Dx);
			ip.Y = ClipperLib.Clipper.Round(q);
			if (Math.abs(edge1.Dx) < Math.abs(edge2.Dx))
				ip.X = ClipperLib.Clipper.Round(edge1.Dx * q + b1);
			else
				ip.X = ClipperLib.Clipper.Round(edge2.Dx * q + b2);
		}
		if (ip.Y < edge1.Top.Y || ip.Y < edge2.Top.Y)
		{
			if (edge1.Top.Y > edge2.Top.Y)
			{
				ip.Y = edge1.Top.Y;
				ip.X = ClipperLib.Clipper.TopX(edge2, edge1.Top.Y);
				return ip.X < edge1.Top.X;
			}
			else
				ip.Y = edge2.Top.Y;
			if (Math.abs(edge1.Dx) < Math.abs(edge2.Dx))
				ip.X = ClipperLib.Clipper.TopX(edge1, ip.Y);
			else
				ip.X = ClipperLib.Clipper.TopX(edge2, ip.Y);
		}
		//finally, don't allow 'ip' to be BELOW curr.Y (ie bottom of scanbeam) ...
		if (ip.Y > edge1.Curr.Y)
		{
			ip.Y = edge1.Curr.Y;
			//better to use the more vertical edge to derive X ...
			if (Math.abs(edge1.Dx) > Math.abs(edge2.Dx))
				ip.X = ClipperLib.Clipper.TopX(edge2, ip.Y);
			else
				ip.X = ClipperLib.Clipper.TopX(edge1, ip.Y);
		}
	};

	ClipperLib.Clipper.prototype.ProcessEdgesAtTopOfScanbeam = function (topY)
	{
		var e = this.m_ActiveEdges;

		while (e !== null)
		{
			//1. process maxima, treating them as if they're 'bent' horizontal edges,
			//   but exclude maxima with horizontal edges. nb: e can't be a horizontal.
			var IsMaximaEdge = this.IsMaxima(e, topY);
			if (IsMaximaEdge)
			{
				var eMaxPair = this.GetMaximaPairEx(e);
				IsMaximaEdge = (eMaxPair === null || !ClipperLib.ClipperBase.IsHorizontal(eMaxPair));
			}
			if (IsMaximaEdge)
			{
				if (this.StrictlySimple)
				{
					this.InsertMaxima(e.Top.X);
				}
				var ePrev = e.PrevInAEL;
				this.DoMaxima(e);
				if (ePrev === null)
					e = this.m_ActiveEdges;
				else
					e = ePrev.NextInAEL;
			}
			else
			{
				//2. promote horizontal edges, otherwise update Curr.X and Curr.Y ...
				if (this.IsIntermediate(e, topY) && ClipperLib.ClipperBase.IsHorizontal(e.NextInLML))
				{
					e = this.UpdateEdgeIntoAEL(e);
					if (e.OutIdx >= 0)
						this.AddOutPt(e, e.Bot);
					this.AddEdgeToSEL(e);
				}
				else
				{
					e.Curr.X = ClipperLib.Clipper.TopX(e, topY);
					e.Curr.Y = topY;
				}

				if (ClipperLib.use_xyz)
				{
					if (e.Top.Y === topY) e.Curr.Z = e.Top.Z;
					else if (e.Bot.Y === topY) e.Curr.Z = e.Bot.Z;
					else e.Curr.Z = 0;
				}

				//When StrictlySimple and 'e' is being touched by another edge, then
				//make sure both edges have a vertex here ...
				if (this.StrictlySimple)
				{
					var ePrev = e.PrevInAEL;
					if ((e.OutIdx >= 0) && (e.WindDelta !== 0) && ePrev !== null &&
						(ePrev.OutIdx >= 0) && (ePrev.Curr.X === e.Curr.X) &&
						(ePrev.WindDelta !== 0))
					{
						var ip = new ClipperLib.IntPoint1(e.Curr);

						if (ClipperLib.use_xyz)
						{
							this.SetZ(ip, ePrev, e);
						}

						var op = this.AddOutPt(ePrev, ip);
						var op2 = this.AddOutPt(e, ip);
						this.AddJoin(op, op2, ip); //StrictlySimple (type-3) join
					}
				}
				e = e.NextInAEL;
			}
		}
		//3. Process horizontals at the Top of the scanbeam ...
		this.ProcessHorizontals();
		this.m_Maxima = null;
		//4. Promote intermediate vertices ...
		e = this.m_ActiveEdges;
		while (e !== null)
		{
			if (this.IsIntermediate(e, topY))
			{
				var op = null;
				if (e.OutIdx >= 0)
					op = this.AddOutPt(e, e.Top);
				e = this.UpdateEdgeIntoAEL(e);
				//if output polygons share an edge, they'll need joining later ...
				var ePrev = e.PrevInAEL;
				var eNext = e.NextInAEL;

				if (ePrev !== null && ePrev.Curr.X === e.Bot.X && ePrev.Curr.Y === e.Bot.Y && op !== null && ePrev.OutIdx >= 0 && ePrev.Curr.Y === ePrev.Top.Y && ClipperLib.ClipperBase.SlopesEqual5(e.Curr, e.Top, ePrev.Curr, ePrev.Top, this.m_UseFullRange) && (e.WindDelta !== 0) && (ePrev.WindDelta !== 0))
				{
					var op2 = this.AddOutPt(ePrev2, e.Bot);
					this.AddJoin(op, op2, e.Top);
				}
				else if (eNext !== null && eNext.Curr.X === e.Bot.X && eNext.Curr.Y === e.Bot.Y && op !== null && eNext.OutIdx >= 0 && eNext.Curr.Y === eNext.Top.Y && ClipperLib.ClipperBase.SlopesEqual5(e.Curr, e.Top, eNext.Curr, eNext.Top, this.m_UseFullRange) && (e.WindDelta !== 0) && (eNext.WindDelta !== 0))
				{
					var op2 = this.AddOutPt(eNext, e.Bot);
					this.AddJoin(op, op2, e.Top);
				}
			}
			e = e.NextInAEL;
		}
	};

	ClipperLib.Clipper.prototype.DoMaxima = function (e)
	{
		var eMaxPair = this.GetMaximaPairEx(e);
		if (eMaxPair === null)
		{
			if (e.OutIdx >= 0)
				this.AddOutPt(e, e.Top);
			this.DeleteFromAEL(e);
			return;
		}
		var eNext = e.NextInAEL;
		while (eNext !== null && eNext !== eMaxPair)
		{
			this.IntersectEdges(e, eNext, e.Top);
			this.SwapPositionsInAEL(e, eNext);
			eNext = e.NextInAEL;
		}
		if (e.OutIdx === -1 && eMaxPair.OutIdx === -1)
		{
			this.DeleteFromAEL(e);
			this.DeleteFromAEL(eMaxPair);
		}
		else if (e.OutIdx >= 0 && eMaxPair.OutIdx >= 0)
		{
			if (e.OutIdx >= 0) this.AddLocalMaxPoly(e, eMaxPair, e.Top);
			this.DeleteFromAEL(e);
			this.DeleteFromAEL(eMaxPair);
		}
		else if (ClipperLib.use_lines && e.WindDelta === 0)
		{
			if (e.OutIdx >= 0)
			{
				this.AddOutPt(e, e.Top);
				e.OutIdx = ClipperLib.ClipperBase.Unassigned;
			}
			this.DeleteFromAEL(e);
			if (eMaxPair.OutIdx >= 0)
			{
				this.AddOutPt(eMaxPair, e.Top);
				eMaxPair.OutIdx = ClipperLib.ClipperBase.Unassigned;
			}
			this.DeleteFromAEL(eMaxPair);
		}
		else
			ClipperLib.Error("DoMaxima error");
	};

	ClipperLib.Clipper.ReversePaths = function (polys)
	{
		for (var i = 0, len = polys.length; i < len; i++)
			polys[i].reverse();
	};

	ClipperLib.Clipper.Orientation = function (poly)
	{
		return ClipperLib.Clipper.Area(poly) >= 0;
	};

	ClipperLib.Clipper.prototype.PointCount = function (pts)
	{
		if (pts === null)
			return 0;
		var result = 0;
		var p = pts;
		do {
			result++;
			p = p.Next;
		}
		while (p !== pts)
		return result;
	};

	ClipperLib.Clipper.prototype.BuildResult = function (polyg)
	{
		ClipperLib.Clear(polyg);
		for (var i = 0, ilen = this.m_PolyOuts.length; i < ilen; i++)
		{
			var outRec = this.m_PolyOuts[i];
			if (outRec.Pts === null)
				continue;
			var p = outRec.Pts.Prev;
			var cnt = this.PointCount(p);
			if (cnt < 2)
				continue;
			var pg = new Array(cnt);
			for (var j = 0; j < cnt; j++)
			{
				pg[j] = p.Pt;
				p = p.Prev;
			}
			polyg.push(pg);
		}
	};

	ClipperLib.Clipper.prototype.BuildResult2 = function (polytree)
	{
		polytree.Clear();
		//add each output polygon/contour to polytree ...
		//polytree.m_AllPolys.set_Capacity(this.m_PolyOuts.length);
		for (var i = 0, ilen = this.m_PolyOuts.length; i < ilen; i++)
		{
			var outRec = this.m_PolyOuts[i];
			var cnt = this.PointCount(outRec.Pts);
			if ((outRec.IsOpen && cnt < 2) || (!outRec.IsOpen && cnt < 3))
				continue;
			this.FixHoleLinkage(outRec);
			var pn = new ClipperLib.PolyNode();
			polytree.m_AllPolys.push(pn);
			outRec.PolyNode = pn;
			pn.m_polygon.length = cnt;
			var op = outRec.Pts.Prev;
			for (var j = 0; j < cnt; j++)
			{
				pn.m_polygon[j] = op.Pt;
				op = op.Prev;
			}
		}
		//fixup PolyNode links etc ...
		//polytree.m_Childs.set_Capacity(this.m_PolyOuts.length);
		for (var i = 0, ilen = this.m_PolyOuts.length; i < ilen; i++)
		{
			var outRec = this.m_PolyOuts[i];
			if (outRec.PolyNode === null)
				continue;
			else if (outRec.IsOpen)
			{
				outRec.PolyNode.IsOpen = true;
				polytree.AddChild(outRec.PolyNode);
			}
			else if (outRec.FirstLeft !== null && outRec.FirstLeft.PolyNode !== null)
				outRec.FirstLeft.PolyNode.AddChild(outRec.PolyNode);
			else
				polytree.AddChild(outRec.PolyNode);
		}
	};

	ClipperLib.Clipper.prototype.FixupOutPolyline = function (outRec)
	{
		var pp = outRec.Pts;
		var lastPP = pp.Prev;
		while (pp !== lastPP)
		{
			pp = pp.Next;
			if (ClipperLib.IntPoint.op_Equality(pp.Pt, pp.Prev.Pt))
			{
				if (pp === lastPP)
				{
					lastPP = pp.Prev;
				}
				var tmpPP = pp.Prev;
				tmpPP.Next = pp.Next;
				pp.Next.Prev = tmpPP;
				pp = tmpPP;
			}
		}
		if (pp === pp.Prev)
		{
			outRec.Pts = null;
		}
	};

	ClipperLib.Clipper.prototype.FixupOutPolygon = function (outRec)
	{
		//FixupOutPolygon() - removes duplicate points and simplifies consecutive
		//parallel edges by removing the middle vertex.
		var lastOK = null;
		outRec.BottomPt = null;
		var pp = outRec.Pts;
		var preserveCol = this.PreserveCollinear || this.StrictlySimple;
		for (;;)
		{
			if (pp.Prev === pp || pp.Prev === pp.Next)
			{
				outRec.Pts = null;
				return;
			}

			//test for duplicate points and collinear edges ...
			if ((ClipperLib.IntPoint.op_Equality(pp.Pt, pp.Next.Pt)) || (ClipperLib.IntPoint.op_Equality(pp.Pt, pp.Prev.Pt)) || (ClipperLib.ClipperBase.SlopesEqual4(pp.Prev.Pt, pp.Pt, pp.Next.Pt, this.m_UseFullRange) && (!preserveCol || !this.Pt2IsBetweenPt1AndPt3(pp.Prev.Pt, pp.Pt, pp.Next.Pt))))
			{
				lastOK = null;
				pp.Prev.Next = pp.Next;
				pp.Next.Prev = pp.Prev;
				pp = pp.Prev;
			}
			else if (pp === lastOK)
				break;
			else
			{
				if (lastOK === null)
					lastOK = pp;
				pp = pp.Next;
			}
		}
		outRec.Pts = pp;
	};

	ClipperLib.Clipper.prototype.DupOutPt = function (outPt, InsertAfter)
	{
		var result = new ClipperLib.OutPt();
		//result.Pt = outPt.Pt;
		result.Pt.X = outPt.Pt.X;
		result.Pt.Y = outPt.Pt.Y;
		if (ClipperLib.use_xyz) result.Pt.Z = outPt.Pt.Z;
		result.Idx = outPt.Idx;
		if (InsertAfter)
		{
			result.Next = outPt.Next;
			result.Prev = outPt;
			outPt.Next.Prev = result;
			outPt.Next = result;
		}
		else
		{
			result.Prev = outPt.Prev;
			result.Next = outPt;
			outPt.Prev.Next = result;
			outPt.Prev = result;
		}
		return result;
	};

	ClipperLib.Clipper.prototype.GetOverlap = function (a1, a2, b1, b2, $val)
	{
		if (a1 < a2)
		{
			if (b1 < b2)
			{
				$val.Left = Math.max(a1, b1);
				$val.Right = Math.min(a2, b2);
			}
			else
			{
				$val.Left = Math.max(a1, b2);
				$val.Right = Math.min(a2, b1);
			}
		}
		else
		{
			if (b1 < b2)
			{
				$val.Left = Math.max(a2, b1);
				$val.Right = Math.min(a1, b2);
			}
			else
			{
				$val.Left = Math.max(a2, b2);
				$val.Right = Math.min(a1, b1);
			}
		}
		return $val.Left < $val.Right;
	};

	ClipperLib.Clipper.prototype.JoinHorz = function (op1, op1b, op2, op2b, Pt, DiscardLeft)
	{
		var Dir1 = (op1.Pt.X > op1b.Pt.X ? ClipperLib.Direction.dRightToLeft : ClipperLib.Direction.dLeftToRight);
		var Dir2 = (op2.Pt.X > op2b.Pt.X ? ClipperLib.Direction.dRightToLeft : ClipperLib.Direction.dLeftToRight);
		if (Dir1 === Dir2)
			return false;
		//When DiscardLeft, we want Op1b to be on the Left of Op1, otherwise we
		//want Op1b to be on the Right. (And likewise with Op2 and Op2b.)
		//So, to facilitate this while inserting Op1b and Op2b ...
		//when DiscardLeft, make sure we're AT or RIGHT of Pt before adding Op1b,
		//otherwise make sure we're AT or LEFT of Pt. (Likewise with Op2b.)
		if (Dir1 === ClipperLib.Direction.dLeftToRight)
		{
			while (op1.Next.Pt.X <= Pt.X &&
				op1.Next.Pt.X >= op1.Pt.X && op1.Next.Pt.Y === Pt.Y)
				op1 = op1.Next;
			if (DiscardLeft && (op1.Pt.X !== Pt.X))
				op1 = op1.Next;
			op1b = this.DupOutPt(op1, !DiscardLeft);
			if (ClipperLib.IntPoint.op_Inequality(op1b.Pt, Pt))
			{
				op1 = op1b;
				//op1.Pt = Pt;
				op1.Pt.X = Pt.X;
				op1.Pt.Y = Pt.Y;
				if (ClipperLib.use_xyz) op1.Pt.Z = Pt.Z;
				op1b = this.DupOutPt(op1, !DiscardLeft);
			}
		}
		else
		{
			while (op1.Next.Pt.X >= Pt.X &&
				op1.Next.Pt.X <= op1.Pt.X && op1.Next.Pt.Y === Pt.Y)
				op1 = op1.Next;
			if (!DiscardLeft && (op1.Pt.X !== Pt.X))
				op1 = op1.Next;
			op1b = this.DupOutPt(op1, DiscardLeft);
			if (ClipperLib.IntPoint.op_Inequality(op1b.Pt, Pt))
			{
				op1 = op1b;
				//op1.Pt = Pt;
				op1.Pt.X = Pt.X;
				op1.Pt.Y = Pt.Y;
				if (ClipperLib.use_xyz) op1.Pt.Z = Pt.Z;
				op1b = this.DupOutPt(op1, DiscardLeft);
			}
		}
		if (Dir2 === ClipperLib.Direction.dLeftToRight)
		{
			while (op2.Next.Pt.X <= Pt.X &&
				op2.Next.Pt.X >= op2.Pt.X && op2.Next.Pt.Y === Pt.Y)
				op2 = op2.Next;
			if (DiscardLeft && (op2.Pt.X !== Pt.X))
				op2 = op2.Next;
			op2b = this.DupOutPt(op2, !DiscardLeft);
			if (ClipperLib.IntPoint.op_Inequality(op2b.Pt, Pt))
			{
				op2 = op2b;
				//op2.Pt = Pt;
				op2.Pt.X = Pt.X;
				op2.Pt.Y = Pt.Y;
				if (ClipperLib.use_xyz) op2.Pt.Z = Pt.Z;
				op2b = this.DupOutPt(op2, !DiscardLeft);
			}
		}
		else
		{
			while (op2.Next.Pt.X >= Pt.X &&
				op2.Next.Pt.X <= op2.Pt.X && op2.Next.Pt.Y === Pt.Y)
				op2 = op2.Next;
			if (!DiscardLeft && (op2.Pt.X !== Pt.X))
				op2 = op2.Next;
			op2b = this.DupOutPt(op2, DiscardLeft);
			if (ClipperLib.IntPoint.op_Inequality(op2b.Pt, Pt))
			{
				op2 = op2b;
				//op2.Pt = Pt;
				op2.Pt.X = Pt.X;
				op2.Pt.Y = Pt.Y;
				if (ClipperLib.use_xyz) op2.Pt.Z = Pt.Z;
				op2b = this.DupOutPt(op2, DiscardLeft);
			}
		}
		if ((Dir1 === ClipperLib.Direction.dLeftToRight) === DiscardLeft)
		{
			op1.Prev = op2;
			op2.Next = op1;
			op1b.Next = op2b;
			op2b.Prev = op1b;
		}
		else
		{
			op1.Next = op2;
			op2.Prev = op1;
			op1b.Prev = op2b;
			op2b.Next = op1b;
		}
		return true;
	};

	ClipperLib.Clipper.prototype.JoinPoints = function (j, outRec1, outRec2)
	{
		var op1 = j.OutPt1,
			op1b = new ClipperLib.OutPt();
		var op2 = j.OutPt2,
			op2b = new ClipperLib.OutPt();
		//There are 3 kinds of joins for output polygons ...
		//1. Horizontal joins where Join.OutPt1 & Join.OutPt2 are vertices anywhere
		//along (horizontal) collinear edges (& Join.OffPt is on the same horizontal).
		//2. Non-horizontal joins where Join.OutPt1 & Join.OutPt2 are at the same
		//location at the Bottom of the overlapping segment (& Join.OffPt is above).
		//3. StrictlySimple joins where edges touch but are not collinear and where
		//Join.OutPt1, Join.OutPt2 & Join.OffPt all share the same point.
		var isHorizontal = (j.OutPt1.Pt.Y === j.OffPt.Y);
		if (isHorizontal && (ClipperLib.IntPoint.op_Equality(j.OffPt, j.OutPt1.Pt)) && (ClipperLib.IntPoint.op_Equality(j.OffPt, j.OutPt2.Pt)))
		{
			//Strictly Simple join ...
			if (outRec1 !== outRec2) return false;

			op1b = j.OutPt1.Next;
			while (op1b !== op1 && (ClipperLib.IntPoint.op_Equality(op1b.Pt, j.OffPt)))
				op1b = op1b.Next;
			var reverse1 = (op1b.Pt.Y > j.OffPt.Y);
			op2b = j.OutPt2.Next;
			while (op2b !== op2 && (ClipperLib.IntPoint.op_Equality(op2b.Pt, j.OffPt)))
				op2b = op2b.Next;
			var reverse2 = (op2b.Pt.Y > j.OffPt.Y);
			if (reverse1 === reverse2)
				return false;
			if (reverse1)
			{
				op1b = this.DupOutPt(op1, false);
				op2b = this.DupOutPt(op2, true);
				op1.Prev = op2;
				op2.Next = op1;
				op1b.Next = op2b;
				op2b.Prev = op1b;
				j.OutPt1 = op1;
				j.OutPt2 = op1b;
				return true;
			}
			else
			{
				op1b = this.DupOutPt(op1, true);
				op2b = this.DupOutPt(op2, false);
				op1.Next = op2;
				op2.Prev = op1;
				op1b.Prev = op2b;
				op2b.Next = op1b;
				j.OutPt1 = op1;
				j.OutPt2 = op1b;
				return true;
			}
		}
		else if (isHorizontal)
		{
			//treat horizontal joins differently to non-horizontal joins since with
			//them we're not yet sure where the overlapping is. OutPt1.Pt & OutPt2.Pt
			//may be anywhere along the horizontal edge.
			op1b = op1;
			while (op1.Prev.Pt.Y === op1.Pt.Y && op1.Prev !== op1b && op1.Prev !== op2)
				op1 = op1.Prev;
			while (op1b.Next.Pt.Y === op1b.Pt.Y && op1b.Next !== op1 && op1b.Next !== op2)
				op1b = op1b.Next;
			if (op1b.Next === op1 || op1b.Next === op2)
				return false;
			//a flat 'polygon'
			op2b = op2;
			while (op2.Prev.Pt.Y === op2.Pt.Y && op2.Prev !== op2b && op2.Prev !== op1b)
				op2 = op2.Prev;
			while (op2b.Next.Pt.Y === op2b.Pt.Y && op2b.Next !== op2 && op2b.Next !== op1)
				op2b = op2b.Next;
			if (op2b.Next === op2 || op2b.Next === op1)
				return false;
			//a flat 'polygon'
			//Op1 -. Op1b & Op2 -. Op2b are the extremites of the horizontal edges

			var $val = {
				Left: null,
				Right: null
			};

			if (!this.GetOverlap(op1.Pt.X, op1b.Pt.X, op2.Pt.X, op2b.Pt.X, $val))
				return false;
			var Left = $val.Left;
			var Right = $val.Right;

			//DiscardLeftSide: when overlapping edges are joined, a spike will created
			//which needs to be cleaned up. However, we don't want Op1 or Op2 caught up
			//on the discard Side as either may still be needed for other joins ...
			var Pt = new ClipperLib.IntPoint0();
			var DiscardLeftSide;
			if (op1.Pt.X >= Left && op1.Pt.X <= Right)
			{
				//Pt = op1.Pt;
				Pt.X = op1.Pt.X;
				Pt.Y = op1.Pt.Y;
				if (ClipperLib.use_xyz) Pt.Z = op1.Pt.Z;
				DiscardLeftSide = (op1.Pt.X > op1b.Pt.X);
			}
			else if (op2.Pt.X >= Left && op2.Pt.X <= Right)
			{
				//Pt = op2.Pt;
				Pt.X = op2.Pt.X;
				Pt.Y = op2.Pt.Y;
				if (ClipperLib.use_xyz) Pt.Z = op2.Pt.Z;
				DiscardLeftSide = (op2.Pt.X > op2b.Pt.X);
			}
			else if (op1b.Pt.X >= Left && op1b.Pt.X <= Right)
			{
				//Pt = op1b.Pt;
				Pt.X = op1b.Pt.X;
				Pt.Y = op1b.Pt.Y;
				if (ClipperLib.use_xyz) Pt.Z = op1b.Pt.Z;
				DiscardLeftSide = op1b.Pt.X > op1.Pt.X;
			}
			else
			{
				//Pt = op2b.Pt;
				Pt.X = op2b.Pt.X;
				Pt.Y = op2b.Pt.Y;
				if (ClipperLib.use_xyz) Pt.Z = op2b.Pt.Z;
				DiscardLeftSide = (op2b.Pt.X > op2.Pt.X);
			}
			j.OutPt1 = op1;
			j.OutPt2 = op2;
			return this.JoinHorz(op1, op1b, op2, op2b, Pt, DiscardLeftSide);
		}
		else
		{
			//nb: For non-horizontal joins ...
			//    1. Jr.OutPt1.Pt.Y == Jr.OutPt2.Pt.Y
			//    2. Jr.OutPt1.Pt > Jr.OffPt.Y
			//make sure the polygons are correctly oriented ...
			op1b = op1.Next;
			while ((ClipperLib.IntPoint.op_Equality(op1b.Pt, op1.Pt)) && (op1b !== op1))
				op1b = op1b.Next;
			var Reverse1 = ((op1b.Pt.Y > op1.Pt.Y) || !ClipperLib.ClipperBase.SlopesEqual4(op1.Pt, op1b.Pt, j.OffPt, this.m_UseFullRange));
			if (Reverse1)
			{
				op1b = op1.Prev;
				while ((ClipperLib.IntPoint.op_Equality(op1b.Pt, op1.Pt)) && (op1b !== op1))
					op1b = op1b.Prev;

				if ((op1b.Pt.Y > op1.Pt.Y) || !ClipperLib.ClipperBase.SlopesEqual4(op1.Pt, op1b.Pt, j.OffPt, this.m_UseFullRange))
					return false;
			}
			op2b = op2.Next;
			while ((ClipperLib.IntPoint.op_Equality(op2b.Pt, op2.Pt)) && (op2b !== op2))
				op2b = op2b.Next;

			var Reverse2 = ((op2b.Pt.Y > op2.Pt.Y) || !ClipperLib.ClipperBase.SlopesEqual4(op2.Pt, op2b.Pt, j.OffPt, this.m_UseFullRange));
			if (Reverse2)
			{
				op2b = op2.Prev;
				while ((ClipperLib.IntPoint.op_Equality(op2b.Pt, op2.Pt)) && (op2b !== op2))
					op2b = op2b.Prev;

				if ((op2b.Pt.Y > op2.Pt.Y) || !ClipperLib.ClipperBase.SlopesEqual4(op2.Pt, op2b.Pt, j.OffPt, this.m_UseFullRange))
					return false;
			}
			if ((op1b === op1) || (op2b === op2) || (op1b === op2b) ||
				((outRec1 === outRec2) && (Reverse1 === Reverse2)))
				return false;
			if (Reverse1)
			{
				op1b = this.DupOutPt(op1, false);
				op2b = this.DupOutPt(op2, true);
				op1.Prev = op2;
				op2.Next = op1;
				op1b.Next = op2b;
				op2b.Prev = op1b;
				j.OutPt1 = op1;
				j.OutPt2 = op1b;
				return true;
			}
			else
			{
				op1b = this.DupOutPt(op1, true);
				op2b = this.DupOutPt(op2, false);
				op1.Next = op2;
				op2.Prev = op1;
				op1b.Prev = op2b;
				op2b.Next = op1b;
				j.OutPt1 = op1;
				j.OutPt2 = op1b;
				return true;
			}
		}
	};

	ClipperLib.Clipper.GetBounds = function (paths)
	{
		var i = 0,
			cnt = paths.length;
		while (i < cnt && paths[i].length === 0) i++;
		if (i === cnt) return new ClipperLib.IntRect(0, 0, 0, 0);
		var result = new ClipperLib.IntRect();
		result.left = paths[i][0].X;
		result.right = result.left;
		result.top = paths[i][0].Y;
		result.bottom = result.top;
		for (; i < cnt; i++)
			for (var j = 0, jlen = paths[i].length; j < jlen; j++)
			{
				if (paths[i][j].X < result.left) result.left = paths[i][j].X;
				else if (paths[i][j].X > result.right) result.right = paths[i][j].X;
				if (paths[i][j].Y < result.top) result.top = paths[i][j].Y;
				else if (paths[i][j].Y > result.bottom) result.bottom = paths[i][j].Y;
			}
		return result;
	}
	ClipperLib.Clipper.prototype.GetBounds2 = function (ops)
	{
		var opStart = ops;
		var result = new ClipperLib.IntRect();
		result.left = ops.Pt.X;
		result.right = ops.Pt.X;
		result.top = ops.Pt.Y;
		result.bottom = ops.Pt.Y;
		ops = ops.Next;
		while (ops !== opStart)
		{
			if (ops.Pt.X < result.left)
				result.left = ops.Pt.X;
			if (ops.Pt.X > result.right)
				result.right = ops.Pt.X;
			if (ops.Pt.Y < result.top)
				result.top = ops.Pt.Y;
			if (ops.Pt.Y > result.bottom)
				result.bottom = ops.Pt.Y;
			ops = ops.Next;
		}
		return result;
	};

	ClipperLib.Clipper.PointInPolygon = function (pt, path)
	{
		//returns 0 if false, +1 if true, -1 if pt ON polygon boundary
		//See "The Point in Polygon Problem for Arbitrary Polygons" by Hormann & Agathos
		//http://citeseerx.ist.psu.edu/viewdoc/download?doi=10.1.1.88.5498&rep=rep1&type=pdf
		var result = 0,
			cnt = path.length;
		if (cnt < 3)
			return 0;
		var ip = path[0];
		for (var i = 1; i <= cnt; ++i)
		{
			var ipNext = (i === cnt ? path[0] : path[i]);
			if (ipNext.Y === pt.Y)
			{
				if ((ipNext.X === pt.X) || (ip.Y === pt.Y && ((ipNext.X > pt.X) === (ip.X < pt.X))))
					return -1;
			}
			if ((ip.Y < pt.Y) !== (ipNext.Y < pt.Y))
			{
				if (ip.X >= pt.X)
				{
					if (ipNext.X > pt.X)
						result = 1 - result;
					else
					{
						var d = (ip.X - pt.X) * (ipNext.Y - pt.Y) - (ipNext.X - pt.X) * (ip.Y - pt.Y);
						if (d === 0)
							return -1;
						else if ((d > 0) === (ipNext.Y > ip.Y))
							result = 1 - result;
					}
				}
				else
				{
					if (ipNext.X > pt.X)
					{
						var d = (ip.X - pt.X) * (ipNext.Y - pt.Y) - (ipNext.X - pt.X) * (ip.Y - pt.Y);
						if (d === 0)
							return -1;
						else if ((d > 0) === (ipNext.Y > ip.Y))
							result = 1 - result;
					}
				}
			}
			ip = ipNext;
		}
		return result;
	};

	ClipperLib.Clipper.prototype.PointInPolygon = function (pt, op)
	{
		//returns 0 if false, +1 if true, -1 if pt ON polygon boundary
		var result = 0;
		var startOp = op;
		var ptx = pt.X,
			pty = pt.Y;
		var poly0x = op.Pt.X,
			poly0y = op.Pt.Y;
		do {
			op = op.Next;
			var poly1x = op.Pt.X,
				poly1y = op.Pt.Y;
			if (poly1y === pty)
			{
				if ((poly1x === ptx) || (poly0y === pty && ((poly1x > ptx) === (poly0x < ptx))))
					return -1;
			}
			if ((poly0y < pty) !== (poly1y < pty))
			{
				if (poly0x >= ptx)
				{
					if (poly1x > ptx)
						result = 1 - result;
					else
					{
						var d = (poly0x - ptx) * (poly1y - pty) - (poly1x - ptx) * (poly0y - pty);
						if (d === 0)
							return -1;
						if ((d > 0) === (poly1y > poly0y))
							result = 1 - result;
					}
				}
				else
				{
					if (poly1x > ptx)
					{
						var d = (poly0x - ptx) * (poly1y - pty) - (poly1x - ptx) * (poly0y - pty);
						if (d === 0)
							return -1;
						if ((d > 0) === (poly1y > poly0y))
							result = 1 - result;
					}
				}
			}
			poly0x = poly1x;
			poly0y = poly1y;
		} while (startOp !== op);

		return result;
	};

	ClipperLib.Clipper.prototype.Poly2ContainsPoly1 = function (outPt1, outPt2)
	{
		var op = outPt1;
		do {
			//nb: PointInPolygon returns 0 if false, +1 if true, -1 if pt on polygon
			var res = this.PointInPolygon(op.Pt, outPt2);
			if (res >= 0)
				return res > 0;
			op = op.Next;
		}
		while (op !== outPt1)
		return true;
	};

	ClipperLib.Clipper.prototype.FixupFirstLefts1 = function (OldOutRec, NewOutRec)
	{
		var outRec, firstLeft;
		for (var i = 0, ilen = this.m_PolyOuts.length; i < ilen; i++)
		{
			outRec = this.m_PolyOuts[i];
			firstLeft = ClipperLib.Clipper.ParseFirstLeft(outRec.FirstLeft);
			if (outRec.Pts !== null && firstLeft === OldOutRec)
			{
				if (this.Poly2ContainsPoly1(outRec.Pts, NewOutRec.Pts))
					outRec.FirstLeft = NewOutRec;
			}
		}
	}

	ClipperLib.Clipper.prototype.FixupFirstLefts2 = function (innerOutRec, outerOutRec)
	{
		//A polygon has split into two such that one is now the inner of the other.
		//It's possible that these polygons now wrap around other polygons, so check
		//every polygon that's also contained by OuterOutRec's FirstLeft container
		//(including nil) to see if they've become inner to the new inner polygon ...
		var orfl = outerOutRec.FirstLeft;
		var outRec, firstLeft;
		for (var i = 0, ilen = this.m_PolyOuts.length; i < ilen; i++)
		{
			outRec = this.m_PolyOuts[i];
			if (outRec.Pts === null || outRec === outerOutRec || outRec === innerOutRec)
				continue;
			firstLeft = ClipperLib.Clipper.ParseFirstLeft(outRec.FirstLeft);
			if (firstLeft !== orfl && firstLeft !== innerOutRec && firstLeft !== outerOutRec)
				continue;
			if (this.Poly2ContainsPoly1(outRec.Pts, innerOutRec.Pts))
				outRec.FirstLeft = innerOutRec;
			else if (this.Poly2ContainsPoly1(outRec.Pts, outerOutRec.Pts))
				outRec.FirstLeft = outerOutRec;
			else if (outRec.FirstLeft === innerOutRec || outRec.FirstLeft === outerOutRec)
				outRec.FirstLeft = orfl;
		}
	}

	ClipperLib.Clipper.prototype.FixupFirstLefts3 = function (OldOutRec, NewOutRec)
	{
		//same as FixupFirstLefts1 but doesn't call Poly2ContainsPoly1()
		var outRec;
		var firstLeft;
		for (var i = 0, ilen = this.m_PolyOuts.length; i < ilen; i++)
		{
			outRec = this.m_PolyOuts[i];
			firstLeft = ClipperLib.Clipper.ParseFirstLeft(outRec.FirstLeft);
			if (outRec.Pts !== null && firstLeft === OldOutRec)
				outRec.FirstLeft = NewOutRec;
		}
	}

	ClipperLib.Clipper.ParseFirstLeft = function (FirstLeft)
	{
		while (FirstLeft !== null && FirstLeft.Pts === null)
			FirstLeft = FirstLeft.FirstLeft;
		return FirstLeft;
	};

	ClipperLib.Clipper.prototype.JoinCommonEdges = function ()
	{
		for (var i = 0, ilen = this.m_Joins.length; i < ilen; i++)
		{
			var join = this.m_Joins[i];
			var outRec1 = this.GetOutRec(join.OutPt1.Idx);
			var outRec2 = this.GetOutRec(join.OutPt2.Idx);
			if (outRec1.Pts === null || outRec2.Pts === null)
				continue;

			if (outRec1.IsOpen || outRec2.IsOpen)
			{
				continue;
			}

			//get the polygon fragment with the correct hole state (FirstLeft)
			//before calling JoinPoints() ...
			var holeStateRec;
			if (outRec1 === outRec2)
				holeStateRec = outRec1;
			else if (this.OutRec1RightOfOutRec2(outRec1, outRec2))
				holeStateRec = outRec2;
			else if (this.OutRec1RightOfOutRec2(outRec2, outRec1))
				holeStateRec = outRec1;
			else
				holeStateRec = this.GetLowermostRec(outRec1, outRec2);

			if (!this.JoinPoints(join, outRec1, outRec2)) continue;

			if (outRec1 === outRec2)
			{
				//instead of joining two polygons, we've just created a new one by
				//splitting one polygon into two.
				outRec1.Pts = join.OutPt1;
				outRec1.BottomPt = null;
				outRec2 = this.CreateOutRec();
				outRec2.Pts = join.OutPt2;
				//update all OutRec2.Pts Idx's ...
				this.UpdateOutPtIdxs(outRec2);

				if (this.Poly2ContainsPoly1(outRec2.Pts, outRec1.Pts))
				{
					//outRec1 contains outRec2 ...
					outRec2.IsHole = !outRec1.IsHole;
					outRec2.FirstLeft = outRec1;
					if (this.m_UsingPolyTree)
						this.FixupFirstLefts2(outRec2, outRec1);
					if ((outRec2.IsHole ^ this.ReverseSolution) == (this.Area$1(outRec2) > 0))
						this.ReversePolyPtLinks(outRec2.Pts);
				}
				else if (this.Poly2ContainsPoly1(outRec1.Pts, outRec2.Pts))
				{
					//outRec2 contains outRec1 ...
					outRec2.IsHole = outRec1.IsHole;
					outRec1.IsHole = !outRec2.IsHole;
					outRec2.FirstLeft = outRec1.FirstLeft;
					outRec1.FirstLeft = outRec2;
					if (this.m_UsingPolyTree)
						this.FixupFirstLefts2(outRec1, outRec2);

					if ((outRec1.IsHole ^ this.ReverseSolution) == (this.Area$1(outRec1) > 0))
						this.ReversePolyPtLinks(outRec1.Pts);
				}
				else
				{
					//the 2 polygons are completely separate ...
					outRec2.IsHole = outRec1.IsHole;
					outRec2.FirstLeft = outRec1.FirstLeft;
					//fixup FirstLeft pointers that may need reassigning to OutRec2
					if (this.m_UsingPolyTree)
						this.FixupFirstLefts1(outRec1, outRec2);
				}
			}
			else
			{
				//joined 2 polygons together ...
				outRec2.Pts = null;
				outRec2.BottomPt = null;
				outRec2.Idx = outRec1.Idx;
				outRec1.IsHole = holeStateRec.IsHole;
				if (holeStateRec === outRec2)
					outRec1.FirstLeft = outRec2.FirstLeft;
				outRec2.FirstLeft = outRec1;
				//fixup FirstLeft pointers that may need reassigning to OutRec1
				if (this.m_UsingPolyTree)
					this.FixupFirstLefts3(outRec2, outRec1);
			}
		}
	};

	ClipperLib.Clipper.prototype.UpdateOutPtIdxs = function (outrec)
	{
		var op = outrec.Pts;
		do {
			op.Idx = outrec.Idx;
			op = op.Prev;
		}
		while (op !== outrec.Pts)
	};

	ClipperLib.Clipper.prototype.DoSimplePolygons = function ()
	{
		var i = 0;
		while (i < this.m_PolyOuts.length)
		{
			var outrec = this.m_PolyOuts[i++];
			var op = outrec.Pts;
			if (op === null || outrec.IsOpen)
				continue;
			do //for each Pt in Polygon until duplicate found do ...
			{
				var op2 = op.Next;
				while (op2 !== outrec.Pts)
				{
					if ((ClipperLib.IntPoint.op_Equality(op.Pt, op2.Pt)) && op2.Next !== op && op2.Prev !== op)
					{
						//split the polygon into two ...
						var op3 = op.Prev;
						var op4 = op2.Prev;
						op.Prev = op4;
						op4.Next = op;
						op2.Prev = op3;
						op3.Next = op2;
						outrec.Pts = op;
						var outrec2 = this.CreateOutRec();
						outrec2.Pts = op2;
						this.UpdateOutPtIdxs(outrec2);
						if (this.Poly2ContainsPoly1(outrec2.Pts, outrec.Pts))
						{
							//OutRec2 is contained by OutRec1 ...
							outrec2.IsHole = !outrec.IsHole;
							outrec2.FirstLeft = outrec;
							if (this.m_UsingPolyTree) this.FixupFirstLefts2(outrec2, outrec);

						}
						else if (this.Poly2ContainsPoly1(outrec.Pts, outrec2.Pts))
						{
							//OutRec1 is contained by OutRec2 ...
							outrec2.IsHole = outrec.IsHole;
							outrec.IsHole = !outrec2.IsHole;
							outrec2.FirstLeft = outrec.FirstLeft;
							outrec.FirstLeft = outrec2;
							if (this.m_UsingPolyTree) this.FixupFirstLefts2(outrec, outrec2);
						}
						else
						{
							//the 2 polygons are separate ...
							outrec2.IsHole = outrec.IsHole;
							outrec2.FirstLeft = outrec.FirstLeft;
							if (this.m_UsingPolyTree) this.FixupFirstLefts1(outrec, outrec2);
						}
						op2 = op;
						//ie get ready for the next iteration
					}
					op2 = op2.Next;
				}
				op = op.Next;
			}
			while (op !== outrec.Pts)
		}
	};

	ClipperLib.Clipper.Area = function (poly)
	{
		if (!Array.isArray(poly))
			return 0;
		var cnt = poly.length;
		if (cnt < 3)
			return 0;
		var a = 0;
		for (var i = 0, j = cnt - 1; i < cnt; ++i)
		{
			a += (poly[j].X + poly[i].X) * (poly[j].Y - poly[i].Y);
			j = i;
		}
		return -a * 0.5;
	};

	ClipperLib.Clipper.prototype.Area = function (op)
	{
		var opFirst = op;
		if (op === null) return 0;
		var a = 0;
		do {
			a = a + (op.Prev.Pt.X + op.Pt.X) * (op.Prev.Pt.Y - op.Pt.Y);
			op = op.Next;
		} while (op !== opFirst); // && typeof op !== 'undefined');
		return a * 0.5;
	}

	ClipperLib.Clipper.prototype.Area$1 = function (outRec)
	{
		return this.Area(outRec.Pts);
	};

	ClipperLib.Clipper.SimplifyPolygon = function (poly, fillType)
	{
		var result = new Array();
		var c = new ClipperLib.Clipper(0);
		c.StrictlySimple = true;
		c.AddPath(poly, ClipperLib.PolyType.ptSubject, true);
		c.Execute(ClipperLib.ClipType.ctUnion, result, fillType, fillType);
		return result;
	};

	ClipperLib.Clipper.SimplifyPolygons = function (polys, fillType)
	{
		if (typeof (fillType) === "undefined") fillType = ClipperLib.PolyFillType.pftEvenOdd;
		var result = new Array();
		var c = new ClipperLib.Clipper(0);
		c.StrictlySimple = true;
		c.AddPaths(polys, ClipperLib.PolyType.ptSubject, true);
		c.Execute(ClipperLib.ClipType.ctUnion, result, fillType, fillType);
		return result;
	};

	ClipperLib.Clipper.DistanceSqrd = function (pt1, pt2)
	{
		var dx = (pt1.X - pt2.X);
		var dy = (pt1.Y - pt2.Y);
		return (dx * dx + dy * dy);
	};

	ClipperLib.Clipper.DistanceFromLineSqrd = function (pt, ln1, ln2)
	{
		//The equation of a line in general form (Ax + By + C = 0)
		//given 2 points (x¹,y¹) & (x²,y²) is ...
		//(y¹ - y²)x + (x² - x¹)y + (y² - y¹)x¹ - (x² - x¹)y¹ = 0
		//A = (y¹ - y²); B = (x² - x¹); C = (y² - y¹)x¹ - (x² - x¹)y¹
		//perpendicular distance of point (x³,y³) = (Ax³ + By³ + C)/Sqrt(A² + B²)
		//see http://en.wikipedia.org/wiki/Perpendicular_distance
		var A = ln1.Y - ln2.Y;
		var B = ln2.X - ln1.X;
		var C = A * ln1.X + B * ln1.Y;
		C = A * pt.X + B * pt.Y - C;
		return (C * C) / (A * A + B * B);
	};

	ClipperLib.Clipper.SlopesNearCollinear = function (pt1, pt2, pt3, distSqrd)
	{
		//this function is more accurate when the point that's GEOMETRICALLY
		//between the other 2 points is the one that's tested for distance.
		//nb: with 'spikes', either pt1 or pt3 is geometrically between the other pts
		if (Math.abs(pt1.X - pt2.X) > Math.abs(pt1.Y - pt2.Y))
		{
			if ((pt1.X > pt2.X) === (pt1.X < pt3.X))
				return ClipperLib.Clipper.DistanceFromLineSqrd(pt1, pt2, pt3) < distSqrd;
			else if ((pt2.X > pt1.X) === (pt2.X < pt3.X))
				return ClipperLib.Clipper.DistanceFromLineSqrd(pt2, pt1, pt3) < distSqrd;
			else
				return ClipperLib.Clipper.DistanceFromLineSqrd(pt3, pt1, pt2) < distSqrd;
		}
		else
		{
			if ((pt1.Y > pt2.Y) === (pt1.Y < pt3.Y))
				return ClipperLib.Clipper.DistanceFromLineSqrd(pt1, pt2, pt3) < distSqrd;
			else if ((pt2.Y > pt1.Y) === (pt2.Y < pt3.Y))
				return ClipperLib.Clipper.DistanceFromLineSqrd(pt2, pt1, pt3) < distSqrd;
			else
				return ClipperLib.Clipper.DistanceFromLineSqrd(pt3, pt1, pt2) < distSqrd;
		}
	}

	ClipperLib.Clipper.PointsAreClose = function (pt1, pt2, distSqrd)
	{
		var dx = pt1.X - pt2.X;
		var dy = pt1.Y - pt2.Y;
		return ((dx * dx) + (dy * dy) <= distSqrd);
	};

	ClipperLib.Clipper.ExcludeOp = function (op)
	{
		var result = op.Prev;
		result.Next = op.Next;
		op.Next.Prev = result;
		result.Idx = 0;
		return result;
	};

	ClipperLib.Clipper.CleanPolygon = function (path, distance)
	{
		if (typeof (distance) === "undefined") distance = 1.415;
		//distance = proximity in units/pixels below which vertices will be stripped.
		//Default ~= sqrt(2) so when adjacent vertices or semi-adjacent vertices have
		//both x & y coords within 1 unit, then the second vertex will be stripped.
		var cnt = path.length;
		if (cnt === 0)
			return new Array();
		var outPts = new Array(cnt);
		for (var i = 0; i < cnt; ++i)
			outPts[i] = new ClipperLib.OutPt();
		for (var i = 0; i < cnt; ++i)
		{
			outPts[i].Pt = path[i];
			outPts[i].Next = outPts[(i + 1) % cnt];
			outPts[i].Next.Prev = outPts[i];
			outPts[i].Idx = 0;
		}
		var distSqrd = distance * distance;
		var op = outPts[0];
		while (op.Idx === 0 && op.Next !== op.Prev)
		{
			if (ClipperLib.Clipper.PointsAreClose(op.Pt, op.Prev.Pt, distSqrd))
			{
				op = ClipperLib.Clipper.ExcludeOp(op);
				cnt--;
			}
			else if (ClipperLib.Clipper.PointsAreClose(op.Prev.Pt, op.Next.Pt, distSqrd))
			{
				ClipperLib.Clipper.ExcludeOp(op.Next);
				op = ClipperLib.Clipper.ExcludeOp(op);
				cnt -= 2;
			}
			else if (ClipperLib.Clipper.SlopesNearCollinear(op.Prev.Pt, op.Pt, op.Next.Pt, distSqrd))
			{
				op = ClipperLib.Clipper.ExcludeOp(op);
				cnt--;
			}
			else
			{
				op.Idx = 1;
				op = op.Next;
			}
		}
		if (cnt < 3)
			cnt = 0;
		var result = new Array(cnt);
		for (var i = 0; i < cnt; ++i)
		{
			result[i] = new ClipperLib.IntPoint1(op.Pt);
			op = op.Next;
		}
		outPts = null;
		return result;
	};

	ClipperLib.Clipper.CleanPolygons = function (polys, distance)
	{
		var result = new Array(polys.length);
		for (var i = 0, ilen = polys.length; i < ilen; i++)
			result[i] = ClipperLib.Clipper.CleanPolygon(polys[i], distance);
		return result;
	};

	ClipperLib.Clipper.Minkowski = function (pattern, path, IsSum, IsClosed)
	{
		var delta = (IsClosed ? 1 : 0);
		var polyCnt = pattern.length;
		var pathCnt = path.length;
		var result = new Array();
		if (IsSum)
			for (var i = 0; i < pathCnt; i++)
			{
				var p = new Array(polyCnt);
				for (var j = 0, jlen = pattern.length, ip = pattern[j]; j < jlen; j++, ip = pattern[j])
					p[j] = new ClipperLib.IntPoint2(path[i].X + ip.X, path[i].Y + ip.Y);
				result.push(p);
			}
		else
			for (var i = 0; i < pathCnt; i++)
			{
				var p = new Array(polyCnt);
				for (var j = 0, jlen = pattern.length, ip = pattern[j]; j < jlen; j++, ip = pattern[j])
					p[j] = new ClipperLib.IntPoint2(path[i].X - ip.X, path[i].Y - ip.Y);
				result.push(p);
			}
		var quads = new Array();
		for (var i = 0; i < pathCnt - 1 + delta; i++)
			for (var j = 0; j < polyCnt; j++)
			{
				var quad = new Array();
				quad.push(result[i % pathCnt][j % polyCnt]);
				quad.push(result[(i + 1) % pathCnt][j % polyCnt]);
				quad.push(result[(i + 1) % pathCnt][(j + 1) % polyCnt]);
				quad.push(result[i % pathCnt][(j + 1) % polyCnt]);
				if (!ClipperLib.Clipper.Orientation(quad))
					quad.reverse();
				quads.push(quad);
			}
		return quads;
	};

	ClipperLib.Clipper.MinkowskiSum = function (pattern, path_or_paths, pathIsClosed)
	{
		if (!(path_or_paths[0] instanceof Array))
		{
			var path = path_or_paths;
			var paths = ClipperLib.Clipper.Minkowski(pattern, path, true, pathIsClosed);
			var c = new ClipperLib.Clipper();
			c.AddPaths(paths, ClipperLib.PolyType.ptSubject, true);
			c.Execute(ClipperLib.ClipType.ctUnion, paths, ClipperLib.PolyFillType.pftNonZero, ClipperLib.PolyFillType.pftNonZero);
			return paths;
		}
		else
		{
			var paths = path_or_paths;
			var solution = new ClipperLib.Paths();
			var c = new ClipperLib.Clipper();
			for (var i = 0; i < paths.length; ++i)
			{
				var tmp = ClipperLib.Clipper.Minkowski(pattern, paths[i], true, pathIsClosed);
				c.AddPaths(tmp, ClipperLib.PolyType.ptSubject, true);
				if (pathIsClosed)
				{
					var path = ClipperLib.Clipper.TranslatePath(paths[i], pattern[0]);
					c.AddPath(path, ClipperLib.PolyType.ptClip, true);
				}
			}
			c.Execute(ClipperLib.ClipType.ctUnion, solution,
				ClipperLib.PolyFillType.pftNonZero, ClipperLib.PolyFillType.pftNonZero);
			return solution;
		}
	}

	ClipperLib.Clipper.TranslatePath = function (path, delta)
	{
		var outPath = new ClipperLib.Path();
		for (var i = 0; i < path.length; i++)
			outPath.push(new ClipperLib.IntPoint2(path[i].X + delta.X, path[i].Y + delta.Y));
		return outPath;
	}

	ClipperLib.Clipper.MinkowskiDiff = function (poly1, poly2)
	{
		var paths = ClipperLib.Clipper.Minkowski(poly1, poly2, false, true);
		var c = new ClipperLib.Clipper();
		c.AddPaths(paths, ClipperLib.PolyType.ptSubject, true);
		c.Execute(ClipperLib.ClipType.ctUnion, paths, ClipperLib.PolyFillType.pftNonZero, ClipperLib.PolyFillType.pftNonZero);
		return paths;
	}

	ClipperLib.Clipper.PolyTreeToPaths = function (polytree)
	{
		var result = new Array();
		//result.set_Capacity(polytree.get_Total());
		ClipperLib.Clipper.AddPolyNodeToPaths(polytree, ClipperLib.Clipper.NodeType.ntAny, result);
		return result;
	};

	ClipperLib.Clipper.AddPolyNodeToPaths = function (polynode, nt, paths)
	{
		var match = true;
		switch (nt)
		{
		case ClipperLib.Clipper.NodeType.ntOpen:
			return;
		case ClipperLib.Clipper.NodeType.ntClosed:
			match = !polynode.IsOpen;
			break;
		default:
			break;
		}
		if (polynode.m_polygon.length > 0 && match)
			paths.push(polynode.m_polygon);
		for (var $i3 = 0, $t3 = polynode.Childs(), $l3 = $t3.length, pn = $t3[$i3]; $i3 < $l3; $i3++, pn = $t3[$i3])
			ClipperLib.Clipper.AddPolyNodeToPaths(pn, nt, paths);
	};

	ClipperLib.Clipper.OpenPathsFromPolyTree = function (polytree)
	{
		var result = new ClipperLib.Paths();
		//result.set_Capacity(polytree.ChildCount());
		for (var i = 0, ilen = polytree.ChildCount(); i < ilen; i++)
			if (polytree.Childs()[i].IsOpen)
				result.push(polytree.Childs()[i].m_polygon);
		return result;
	};

	ClipperLib.Clipper.ClosedPathsFromPolyTree = function (polytree)
	{
		var result = new ClipperLib.Paths();
		//result.set_Capacity(polytree.Total());
		ClipperLib.Clipper.AddPolyNodeToPaths(polytree, ClipperLib.Clipper.NodeType.ntClosed, result);
		return result;
	};

	Inherit(ClipperLib.Clipper, ClipperLib.ClipperBase);
	ClipperLib.Clipper.NodeType = {
		ntAny: 0,
		ntOpen: 1,
		ntClosed: 2
	};

	/**
	* @constructor
	*/
	ClipperLib.ClipperOffset = function (miterLimit, arcTolerance)
	{
		if (typeof (miterLimit) === "undefined") miterLimit = 2;
		if (typeof (arcTolerance) === "undefined") arcTolerance = ClipperLib.ClipperOffset.def_arc_tolerance;
		this.m_destPolys = new ClipperLib.Paths();
		this.m_srcPoly = new ClipperLib.Path();
		this.m_destPoly = new ClipperLib.Path();
		this.m_normals = new Array();
		this.m_delta = 0;
		this.m_sinA = 0;
		this.m_sin = 0;
		this.m_cos = 0;
		this.m_miterLim = 0;
		this.m_StepsPerRad = 0;
		this.m_lowest = new ClipperLib.IntPoint0();
		this.m_polyNodes = new ClipperLib.PolyNode();
		this.MiterLimit = miterLimit;
		this.ArcTolerance = arcTolerance;
		this.m_lowest.X = -1;
	};

	ClipperLib.ClipperOffset.two_pi = 6.28318530717959;
	ClipperLib.ClipperOffset.def_arc_tolerance = 0.25;
	ClipperLib.ClipperOffset.prototype.Clear = function ()
	{
		ClipperLib.Clear(this.m_polyNodes.Childs());
		this.m_lowest.X = -1;
	};

	ClipperLib.ClipperOffset.Round = ClipperLib.Clipper.Round;
	ClipperLib.ClipperOffset.prototype.AddPath = function (path, joinType, endType)
	{
		var highI = path.length - 1;
		if (highI < 0)
			return;
		var newNode = new ClipperLib.PolyNode();
		newNode.m_jointype = joinType;
		newNode.m_endtype = endType;
		//strip duplicate points from path and also get index to the lowest point ...
		if (endType === ClipperLib.EndType.etClosedLine || endType === ClipperLib.EndType.etClosedPolygon)
			while (highI > 0 && ClipperLib.IntPoint.op_Equality(path[0], path[highI]))
				highI--;
		//newNode.m_polygon.set_Capacity(highI + 1);
		newNode.m_polygon.push(path[0]);
		var j = 0,
			k = 0;
		for (var i = 1; i <= highI; i++)
			if (ClipperLib.IntPoint.op_Inequality(newNode.m_polygon[j], path[i]))
			{
				j++;
				newNode.m_polygon.push(path[i]);
				if (path[i].Y > newNode.m_polygon[k].Y || (path[i].Y === newNode.m_polygon[k].Y && path[i].X < newNode.m_polygon[k].X))
					k = j;
			}
		if (endType === ClipperLib.EndType.etClosedPolygon && j < 2) return;

		this.m_polyNodes.AddChild(newNode);
		//if this path's lowest pt is lower than all the others then update m_lowest
		if (endType !== ClipperLib.EndType.etClosedPolygon)
			return;
		if (this.m_lowest.X < 0)
			this.m_lowest = new ClipperLib.IntPoint2(this.m_polyNodes.ChildCount() - 1, k);
		else
		{
			var ip = this.m_polyNodes.Childs()[this.m_lowest.X].m_polygon[this.m_lowest.Y];
			if (newNode.m_polygon[k].Y > ip.Y || (newNode.m_polygon[k].Y === ip.Y && newNode.m_polygon[k].X < ip.X))
				this.m_lowest = new ClipperLib.IntPoint2(this.m_polyNodes.ChildCount() - 1, k);
		}
	};

	ClipperLib.ClipperOffset.prototype.AddPaths = function (paths, joinType, endType)
	{
		for (var i = 0, ilen = paths.length; i < ilen; i++)
			this.AddPath(paths[i], joinType, endType);
	};

	ClipperLib.ClipperOffset.prototype.FixOrientations = function ()
	{
		//fixup orientations of all closed paths if the orientation of the
		//closed path with the lowermost vertex is wrong ...
		if (this.m_lowest.X >= 0 && !ClipperLib.Clipper.Orientation(this.m_polyNodes.Childs()[this.m_lowest.X].m_polygon))
		{
			for (var i = 0; i < this.m_polyNodes.ChildCount(); i++)
			{
				var node = this.m_polyNodes.Childs()[i];
				if (node.m_endtype === ClipperLib.EndType.etClosedPolygon || (node.m_endtype === ClipperLib.EndType.etClosedLine && ClipperLib.Clipper.Orientation(node.m_polygon)))
					node.m_polygon.reverse();
			}
		}
		else
		{
			for (var i = 0; i < this.m_polyNodes.ChildCount(); i++)
			{
				var node = this.m_polyNodes.Childs()[i];
				if (node.m_endtype === ClipperLib.EndType.etClosedLine && !ClipperLib.Clipper.Orientation(node.m_polygon))
					node.m_polygon.reverse();
			}
		}
	};

	ClipperLib.ClipperOffset.GetUnitNormal = function (pt1, pt2)
	{
		var dx = (pt2.X - pt1.X);
		var dy = (pt2.Y - pt1.Y);
		if ((dx === 0) && (dy === 0))
			return new ClipperLib.DoublePoint2(0, 0);
		var f = 1 / Math.sqrt(dx * dx + dy * dy);
		dx *= f;
		dy *= f;
		return new ClipperLib.DoublePoint2(dy, -dx);
	};

	ClipperLib.ClipperOffset.prototype.DoOffset = function (delta)
	{
		this.m_destPolys = new Array();
		this.m_delta = delta;
		//if Zero offset, just copy any CLOSED polygons to m_p and return ...
		if (ClipperLib.ClipperBase.near_zero(delta))
		{
			//this.m_destPolys.set_Capacity(this.m_polyNodes.ChildCount);
			for (var i = 0; i < this.m_polyNodes.ChildCount(); i++)
			{
				var node = this.m_polyNodes.Childs()[i];
				if (node.m_endtype === ClipperLib.EndType.etClosedPolygon)
					this.m_destPolys.push(node.m_polygon);
			}
			return;
		}
		//see offset_triginometry3.svg in the documentation folder ...
		if (this.MiterLimit > 2)
			this.m_miterLim = 2 / (this.MiterLimit * this.MiterLimit);
		else
			this.m_miterLim = 0.5;
		var y;
		if (this.ArcTolerance <= 0)
			y = ClipperLib.ClipperOffset.def_arc_tolerance;
		else if (this.ArcTolerance > Math.abs(delta) * ClipperLib.ClipperOffset.def_arc_tolerance)
			y = Math.abs(delta) * ClipperLib.ClipperOffset.def_arc_tolerance;
		else
			y = this.ArcTolerance;
		//see offset_triginometry2.svg in the documentation folder ...
		var steps = 3.14159265358979 / Math.acos(1 - y / Math.abs(delta));
		this.m_sin = Math.sin(ClipperLib.ClipperOffset.two_pi / steps);
		this.m_cos = Math.cos(ClipperLib.ClipperOffset.two_pi / steps);
		this.m_StepsPerRad = steps / ClipperLib.ClipperOffset.two_pi;
		if (delta < 0)
			this.m_sin = -this.m_sin;
		//this.m_destPolys.set_Capacity(this.m_polyNodes.ChildCount * 2);
		for (var i = 0; i < this.m_polyNodes.ChildCount(); i++)
		{
			var node = this.m_polyNodes.Childs()[i];
			this.m_srcPoly = node.m_polygon;
			var len = this.m_srcPoly.length;
			if (len === 0 || (delta <= 0 && (len < 3 || node.m_endtype !== ClipperLib.EndType.etClosedPolygon)))
				continue;
			this.m_destPoly = new Array();
			if (len === 1)
			{
				if (node.m_jointype === ClipperLib.JoinType.jtRound)
				{
					var X = 1,
						Y = 0;
					for (var j = 1; j <= steps; j++)
					{
						this.m_destPoly.push(new ClipperLib.IntPoint2(ClipperLib.ClipperOffset.Round(this.m_srcPoly[0].X + X * delta), ClipperLib.ClipperOffset.Round(this.m_srcPoly[0].Y + Y * delta)));
						var X2 = X;
						X = X * this.m_cos - this.m_sin * Y;
						Y = X2 * this.m_sin + Y * this.m_cos;
					}
				}
				else
				{
					var X = -1,
						Y = -1;
					for (var j = 0; j < 4; ++j)
					{
						this.m_destPoly.push(new ClipperLib.IntPoint2(ClipperLib.ClipperOffset.Round(this.m_srcPoly[0].X + X * delta), ClipperLib.ClipperOffset.Round(this.m_srcPoly[0].Y + Y * delta)));
						if (X < 0)
							X = 1;
						else if (Y < 0)
							Y = 1;
						else
							X = -1;
					}
				}
				this.m_destPolys.push(this.m_destPoly);
				continue;
			}
			//build m_normals ...
			this.m_normals.length = 0;
			//this.m_normals.set_Capacity(len);
			for (var j = 0; j < len - 1; j++)
				this.m_normals.push(ClipperLib.ClipperOffset.GetUnitNormal(this.m_srcPoly[j], this.m_srcPoly[j + 1]));
			if (node.m_endtype === ClipperLib.EndType.etClosedLine || node.m_endtype === ClipperLib.EndType.etClosedPolygon)
				this.m_normals.push(ClipperLib.ClipperOffset.GetUnitNormal(this.m_srcPoly[len - 1], this.m_srcPoly[0]));
			else
				this.m_normals.push(new ClipperLib.DoublePoint1(this.m_normals[len - 2]));
			if (node.m_endtype === ClipperLib.EndType.etClosedPolygon)
			{
				var k = len - 1;
				for (var j = 0; j < len; j++)
					k = this.OffsetPoint(j, k, node.m_jointype);
				this.m_destPolys.push(this.m_destPoly);
			}
			else if (node.m_endtype === ClipperLib.EndType.etClosedLine)
			{
				var k = len - 1;
				for (var j = 0; j < len; j++)
					k = this.OffsetPoint(j, k, node.m_jointype);
				this.m_destPolys.push(this.m_destPoly);
				this.m_destPoly = new Array();
				//re-build m_normals ...
				var n = this.m_normals[len - 1];
				for (var j = len - 1; j > 0; j--)
					this.m_normals[j] = new ClipperLib.DoublePoint2(-this.m_normals[j - 1].X, -this.m_normals[j - 1].Y);
				this.m_normals[0] = new ClipperLib.DoublePoint2(-n.X, -n.Y);
				k = 0;
				for (var j = len - 1; j >= 0; j--)
					k = this.OffsetPoint(j, k, node.m_jointype);
				this.m_destPolys.push(this.m_destPoly);
			}
			else
			{
				var k = 0;
				for (var j = 1; j < len - 1; ++j)
					k = this.OffsetPoint(j, k, node.m_jointype);
				var pt1;
				if (node.m_endtype === ClipperLib.EndType.etOpenButt)
				{
					var j = len - 1;
					pt1 = new ClipperLib.IntPoint2(ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X + this.m_normals[j].X * delta), ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y + this.m_normals[j].Y * delta));
					this.m_destPoly.push(pt1);
					pt1 = new ClipperLib.IntPoint2(ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X - this.m_normals[j].X * delta), ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y - this.m_normals[j].Y * delta));
					this.m_destPoly.push(pt1);
				}
				else
				{
					var j = len - 1;
					k = len - 2;
					this.m_sinA = 0;
					this.m_normals[j] = new ClipperLib.DoublePoint2(-this.m_normals[j].X, -this.m_normals[j].Y);
					if (node.m_endtype === ClipperLib.EndType.etOpenSquare)
						this.DoSquare(j, k);
					else
						this.DoRound(j, k);
				}
				//re-build m_normals ...
				for (var j = len - 1; j > 0; j--)
					this.m_normals[j] = new ClipperLib.DoublePoint2(-this.m_normals[j - 1].X, -this.m_normals[j - 1].Y);
				this.m_normals[0] = new ClipperLib.DoublePoint2(-this.m_normals[1].X, -this.m_normals[1].Y);
				k = len - 1;
				for (var j = k - 1; j > 0; --j)
					k = this.OffsetPoint(j, k, node.m_jointype);
				if (node.m_endtype === ClipperLib.EndType.etOpenButt)
				{
					pt1 = new ClipperLib.IntPoint2(ClipperLib.ClipperOffset.Round(this.m_srcPoly[0].X - this.m_normals[0].X * delta), ClipperLib.ClipperOffset.Round(this.m_srcPoly[0].Y - this.m_normals[0].Y * delta));
					this.m_destPoly.push(pt1);
					pt1 = new ClipperLib.IntPoint2(ClipperLib.ClipperOffset.Round(this.m_srcPoly[0].X + this.m_normals[0].X * delta), ClipperLib.ClipperOffset.Round(this.m_srcPoly[0].Y + this.m_normals[0].Y * delta));
					this.m_destPoly.push(pt1);
				}
				else
				{
					k = 1;
					this.m_sinA = 0;
					if (node.m_endtype === ClipperLib.EndType.etOpenSquare)
						this.DoSquare(0, 1);
					else
						this.DoRound(0, 1);
				}
				this.m_destPolys.push(this.m_destPoly);
			}
		}
	};

	ClipperLib.ClipperOffset.prototype.Execute = function ()
	{
		var a = arguments,
			ispolytree = a[0] instanceof ClipperLib.PolyTree;
		if (!ispolytree) // function (solution, delta)
		{
			var solution = a[0],
				delta = a[1];
			ClipperLib.Clear(solution);
			this.FixOrientations();
			this.DoOffset(delta);
			//now clean up 'corners' ...
			var clpr = new ClipperLib.Clipper(0);
			clpr.AddPaths(this.m_destPolys, ClipperLib.PolyType.ptSubject, true);
			if (delta > 0)
			{
				clpr.Execute(ClipperLib.ClipType.ctUnion, solution, ClipperLib.PolyFillType.pftPositive, ClipperLib.PolyFillType.pftPositive);
			}
			else
			{
				var r = ClipperLib.Clipper.GetBounds(this.m_destPolys);
				var outer = new ClipperLib.Path();
				outer.push(new ClipperLib.IntPoint2(r.left - 10, r.bottom + 10));
				outer.push(new ClipperLib.IntPoint2(r.right + 10, r.bottom + 10));
				outer.push(new ClipperLib.IntPoint2(r.right + 10, r.top - 10));
				outer.push(new ClipperLib.IntPoint2(r.left - 10, r.top - 10));
				clpr.AddPath(outer, ClipperLib.PolyType.ptSubject, true);
				clpr.ReverseSolution = true;
				clpr.Execute(ClipperLib.ClipType.ctUnion, solution, ClipperLib.PolyFillType.pftNegative, ClipperLib.PolyFillType.pftNegative);
				if (solution.length > 0)
					solution.splice(0, 1);
			}
			//console.log(JSON.stringify(solution));
		}
		else // function (polytree, delta)
		{
			var solution = a[0],
				delta = a[1];
			solution.Clear();
			this.FixOrientations();
			this.DoOffset(delta);
			//now clean up 'corners' ...
			var clpr = new ClipperLib.Clipper(0);
			clpr.AddPaths(this.m_destPolys, ClipperLib.PolyType.ptSubject, true);
			if (delta > 0)
			{
				clpr.Execute(ClipperLib.ClipType.ctUnion, solution, ClipperLib.PolyFillType.pftPositive, ClipperLib.PolyFillType.pftPositive);
			}
			else
			{
				var r = ClipperLib.Clipper.GetBounds(this.m_destPolys);
				var outer = new ClipperLib.Path();
				outer.push(new ClipperLib.IntPoint2(r.left - 10, r.bottom + 10));
				outer.push(new ClipperLib.IntPoint2(r.right + 10, r.bottom + 10));
				outer.push(new ClipperLib.IntPoint2(r.right + 10, r.top - 10));
				outer.push(new ClipperLib.IntPoint2(r.left - 10, r.top - 10));
				clpr.AddPath(outer, ClipperLib.PolyType.ptSubject, true);
				clpr.ReverseSolution = true;
				clpr.Execute(ClipperLib.ClipType.ctUnion, solution, ClipperLib.PolyFillType.pftNegative, ClipperLib.PolyFillType.pftNegative);
				//remove the outer PolyNode rectangle ...
				if (solution.ChildCount() === 1 && solution.Childs()[0].ChildCount() > 0)
				{
					var outerNode = solution.Childs()[0];
					//solution.Childs.set_Capacity(outerNode.ChildCount);
					solution.Childs()[0] = outerNode.Childs()[0];
					solution.Childs()[0].m_Parent = solution;
					for (var i = 1; i < outerNode.ChildCount(); i++)
						solution.AddChild(outerNode.Childs()[i]);
				}
				else
					solution.Clear();
			}
		}
	};

	ClipperLib.ClipperOffset.prototype.OffsetPoint = function (j, k, jointype)
	{
		//cross product ...
		this.m_sinA = (this.m_normals[k].X * this.m_normals[j].Y - this.m_normals[j].X * this.m_normals[k].Y);

		if (Math.abs(this.m_sinA * this.m_delta) < 1.0)
		{
			//dot product ...
			var cosA = (this.m_normals[k].X * this.m_normals[j].X + this.m_normals[j].Y * this.m_normals[k].Y);
			if (cosA > 0) // angle ==> 0 degrees
			{
				this.m_destPoly.push(new ClipperLib.IntPoint2(ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X + this.m_normals[k].X * this.m_delta),
					ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y + this.m_normals[k].Y * this.m_delta)));
				return k;
			}
			//else angle ==> 180 degrees
		}
		else if (this.m_sinA > 1)
			this.m_sinA = 1.0;
		else if (this.m_sinA < -1)
			this.m_sinA = -1.0;
		if (this.m_sinA * this.m_delta < 0)
		{
			this.m_destPoly.push(new ClipperLib.IntPoint2(ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X + this.m_normals[k].X * this.m_delta),
				ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y + this.m_normals[k].Y * this.m_delta)));
			this.m_destPoly.push(new ClipperLib.IntPoint1(this.m_srcPoly[j]));
			this.m_destPoly.push(new ClipperLib.IntPoint2(ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X + this.m_normals[j].X * this.m_delta),
				ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y + this.m_normals[j].Y * this.m_delta)));
		}
		else
			switch (jointype)
			{
			case ClipperLib.JoinType.jtMiter:
				{
					var r = 1 + (this.m_normals[j].X * this.m_normals[k].X + this.m_normals[j].Y * this.m_normals[k].Y);
					if (r >= this.m_miterLim)
						this.DoMiter(j, k, r);
					else
						this.DoSquare(j, k);
					break;
				}
			case ClipperLib.JoinType.jtSquare:
				this.DoSquare(j, k);
				break;
			case ClipperLib.JoinType.jtRound:
				this.DoRound(j, k);
				break;
			}
		k = j;
		return k;
	};

	ClipperLib.ClipperOffset.prototype.DoSquare = function (j, k)
	{
		var dx = Math.tan(Math.atan2(this.m_sinA,
			this.m_normals[k].X * this.m_normals[j].X + this.m_normals[k].Y * this.m_normals[j].Y) / 4);
		this.m_destPoly.push(new ClipperLib.IntPoint2(
			ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X + this.m_delta * (this.m_normals[k].X - this.m_normals[k].Y * dx)),
			ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y + this.m_delta * (this.m_normals[k].Y + this.m_normals[k].X * dx))));
		this.m_destPoly.push(new ClipperLib.IntPoint2(
			ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X + this.m_delta * (this.m_normals[j].X + this.m_normals[j].Y * dx)),
			ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y + this.m_delta * (this.m_normals[j].Y - this.m_normals[j].X * dx))));
	};

	ClipperLib.ClipperOffset.prototype.DoMiter = function (j, k, r)
	{
		var q = this.m_delta / r;
		this.m_destPoly.push(new ClipperLib.IntPoint2(
			ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X + (this.m_normals[k].X + this.m_normals[j].X) * q),
			ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y + (this.m_normals[k].Y + this.m_normals[j].Y) * q)));
	};

	ClipperLib.ClipperOffset.prototype.DoRound = function (j, k)
	{
		var a = Math.atan2(this.m_sinA,
			this.m_normals[k].X * this.m_normals[j].X + this.m_normals[k].Y * this.m_normals[j].Y);

		var steps = Math.max(ClipperLib.Cast_Int32(ClipperLib.ClipperOffset.Round(this.m_StepsPerRad * Math.abs(a))), 1);

		var X = this.m_normals[k].X,
			Y = this.m_normals[k].Y,
			X2;
		for (var i = 0; i < steps; ++i)
		{
			this.m_destPoly.push(new ClipperLib.IntPoint2(
				ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X + X * this.m_delta),
				ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y + Y * this.m_delta)));
			X2 = X;
			X = X * this.m_cos - this.m_sin * Y;
			Y = X2 * this.m_sin + Y * this.m_cos;
		}
		this.m_destPoly.push(new ClipperLib.IntPoint2(
			ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].X + this.m_normals[j].X * this.m_delta),
			ClipperLib.ClipperOffset.Round(this.m_srcPoly[j].Y + this.m_normals[j].Y * this.m_delta)));
	};

	ClipperLib.Error = function (message)
	{
		try
		{
			throw new Error(message);
		}
		catch (err)
		{
			alert(err.message);
		}
	};

	// ---------------------------------------------

	// JS extension by Timo 2013
	ClipperLib.JS = {};

	ClipperLib.JS.AreaOfPolygon = function (poly, scale)
	{
		if (!scale) scale = 1;
		return ClipperLib.Clipper.Area(poly) / (scale * scale);
	};

	ClipperLib.JS.AreaOfPolygons = function (poly, scale)
	{
		if (!scale) scale = 1;
		var area = 0;
		for (var i = 0; i < poly.length; i++)
		{
			area += ClipperLib.Clipper.Area(poly[i]);
		}
		return area / (scale * scale);
	};

	ClipperLib.JS.BoundsOfPath = function (path, scale)
	{
		return ClipperLib.JS.BoundsOfPaths([path], scale);
	};

	ClipperLib.JS.BoundsOfPaths = function (paths, scale)
	{
		if (!scale) scale = 1;
		var bounds = ClipperLib.Clipper.GetBounds(paths);
		bounds.left /= scale;
		bounds.bottom /= scale;
		bounds.right /= scale;
		bounds.top /= scale;
		return bounds;
	};

	// Clean() joins vertices that are too near each other
	// and causes distortion to offsetted polygons without cleaning
	ClipperLib.JS.Clean = function (polygon, delta)
	{
		if (!(polygon instanceof Array)) return [];
		var isPolygons = polygon[0] instanceof Array;
		var polygon = ClipperLib.JS.Clone(polygon);
		if (typeof delta !== "number" || delta === null)
		{
			ClipperLib.Error("Delta is not a number in Clean().");
			return polygon;
		}
		if (polygon.length === 0 || (polygon.length === 1 && polygon[0].length === 0) || delta < 0) return polygon;
		if (!isPolygons) polygon = [polygon];
		var k_length = polygon.length;
		var len, poly, result, d, p, j, i;
		var results = [];
		for (var k = 0; k < k_length; k++)
		{
			poly = polygon[k];
			len = poly.length;
			if (len === 0) continue;
			else if (len < 3)
			{
				result = poly;
				results.push(result);
				continue;
			}
			result = poly;
			d = delta * delta;
			//d = Math.floor(c_delta * c_delta);
			p = poly[0];
			j = 1;
			for (i = 1; i < len; i++)
			{
				if ((poly[i].X - p.X) * (poly[i].X - p.X) +
					(poly[i].Y - p.Y) * (poly[i].Y - p.Y) <= d)
					continue;
				result[j] = poly[i];
				p = poly[i];
				j++;
			}
			p = poly[j - 1];
			if ((poly[0].X - p.X) * (poly[0].X - p.X) +
				(poly[0].Y - p.Y) * (poly[0].Y - p.Y) <= d)
				j--;
			if (j < len)
				result.splice(j, len - j);
			if (result.length) results.push(result);
		}
		if (!isPolygons && results.length) results = results[0];
		else if (!isPolygons && results.length === 0) results = [];
		else if (isPolygons && results.length === 0) results = [
			[]
		];
		return results;
	}
	// Make deep copy of Polygons or Polygon
	// so that also IntPoint objects are cloned and not only referenced
	// This should be the fastest way
	ClipperLib.JS.Clone = function (polygon)
	{
		if (!(polygon instanceof Array)) return [];
		if (polygon.length === 0) return [];
		else if (polygon.length === 1 && polygon[0].length === 0) return [
			[]
		];
		var isPolygons = polygon[0] instanceof Array;
		if (!isPolygons) polygon = [polygon];
		var len = polygon.length,
			plen, i, j, result;
		var results = new Array(len);
		for (i = 0; i < len; i++)
		{
			plen = polygon[i].length;
			result = new Array(plen);
			for (j = 0; j < plen; j++)
			{
				result[j] = {
					X: polygon[i][j].X,
					Y: polygon[i][j].Y
				};

			}
			results[i] = result;
		}
		if (!isPolygons) results = results[0];
		return results;
	};

	// Removes points that doesn't affect much to the visual appearance.
	// If middle point is at or under certain distance (tolerance) of the line segment between
	// start and end point, the middle point is removed.
	ClipperLib.JS.Lighten = function (polygon, tolerance)
	{
		if (!(polygon instanceof Array)) return [];
		if (typeof tolerance !== "number" || tolerance === null)
		{
			ClipperLib.Error("Tolerance is not a number in Lighten().")
			return ClipperLib.JS.Clone(polygon);
		}
		if (polygon.length === 0 || (polygon.length === 1 && polygon[0].length === 0) || tolerance < 0)
		{
			return ClipperLib.JS.Clone(polygon);
		}
		var isPolygons = polygon[0] instanceof Array;
		if (!isPolygons) polygon = [polygon];
		var i, j, poly, k, poly2, plen, A, B, P, d, rem, addlast;
		var bxax, byay, l, ax, ay;
		var len = polygon.length;
		var toleranceSq = tolerance * tolerance;
		var results = [];
		for (i = 0; i < len; i++)
		{
			poly = polygon[i];
			plen = poly.length;
			if (plen === 0) continue;
			for (k = 0; k < 1000000; k++) // could be forever loop, but wiser to restrict max repeat count
			{
				poly2 = [];
				plen = poly.length;
				// the first have to added to the end, if first and last are not the same
				// this way we ensure that also the actual last point can be removed if needed
				if (poly[plen - 1].X !== poly[0].X || poly[plen - 1].Y !== poly[0].Y)
				{
					addlast = 1;
					poly.push(
					{
						X: poly[0].X,
						Y: poly[0].Y
					});
					plen = poly.length;
				}
				else addlast = 0;
				rem = []; // Indexes of removed points
				for (j = 0; j < plen - 2; j++)
				{
					A = poly[j]; // Start point of line segment
					P = poly[j + 1]; // Middle point. This is the one to be removed.
					B = poly[j + 2]; // End point of line segment
					ax = A.X;
					ay = A.Y;
					bxax = B.X - ax;
					byay = B.Y - ay;
					if (bxax !== 0 || byay !== 0) // To avoid Nan, when A==P && P==B. And to avoid peaks (A==B && A!=P), which have lenght, but not area.
					{
						l = ((P.X - ax) * bxax + (P.Y - ay) * byay) / (bxax * bxax + byay * byay);
						if (l > 1)
						{
							ax = B.X;
							ay = B.Y;
						}
						else if (l > 0)
						{
							ax += bxax * l;
							ay += byay * l;
						}
					}
					bxax = P.X - ax;
					byay = P.Y - ay;
					d = bxax * bxax + byay * byay;
					if (d <= toleranceSq)
					{
						rem[j + 1] = 1;
						j++; // when removed, transfer the pointer to the next one
					}
				}
				// add all unremoved points to poly2
				poly2.push(
				{
					X: poly[0].X,
					Y: poly[0].Y
				});
				for (j = 1; j < plen - 1; j++)
					if (!rem[j]) poly2.push(
					{
						X: poly[j].X,
						Y: poly[j].Y
					});
				poly2.push(
				{
					X: poly[plen - 1].X,
					Y: poly[plen - 1].Y
				});
				// if the first point was added to the end, remove it
				if (addlast) poly.pop();
				// break, if there was not anymore removed points
				if (!rem.length) break;
				// else continue looping using poly2, to check if there are points to remove
				else poly = poly2;
			}
			plen = poly2.length;
			// remove duplicate from end, if needed
			if (poly2[plen - 1].X === poly2[0].X && poly2[plen - 1].Y === poly2[0].Y)
			{
				poly2.pop();
			}
			if (poly2.length > 2) // to avoid two-point-polygons
				results.push(poly2);
		}
		if (!isPolygons)
		{
			results = results[0];
		}
		if (typeof (results) === "undefined")
		{
			results = [];
		}
		return results;
	}

	ClipperLib.JS.PerimeterOfPath = function (path, closed, scale)
	{
		if (typeof (path) === "undefined") return 0;
		var sqrt = Math.sqrt;
		var perimeter = 0.0;
		var p1, p2, p1x = 0.0,
			p1y = 0.0,
			p2x = 0.0,
			p2y = 0.0;
		var j = path.length;
		if (j < 2) return 0;
		if (closed)
		{
			path[j] = path[0];
			j++;
		}
		while (--j)
		{
			p1 = path[j];
			p1x = p1.X;
			p1y = p1.Y;
			p2 = path[j - 1];
			p2x = p2.X;
			p2y = p2.Y;
			perimeter += sqrt((p1x - p2x) * (p1x - p2x) + (p1y - p2y) * (p1y - p2y));
		}
		if (closed) path.pop();
		return perimeter / scale;
	};

	ClipperLib.JS.PerimeterOfPaths = function (paths, closed, scale)
	{
		if (!scale) scale = 1;
		var perimeter = 0;
		for (var i = 0; i < paths.length; i++)
		{
			perimeter += ClipperLib.JS.PerimeterOfPath(paths[i], closed, scale);
		}
		return perimeter;
	};

	ClipperLib.JS.ScaleDownPath = function (path, scale)
	{
		var i, p;
		if (!scale) scale = 1;
		i = path.length;
		while (i--)
		{
			p = path[i];
			p.X = p.X / scale;
			p.Y = p.Y / scale;
		}
	};

	ClipperLib.JS.ScaleDownPaths = function (paths, scale)
	{
		var i, j, p;
		if (!scale) scale = 1;
		i = paths.length;
		while (i--)
		{
			j = paths[i].length;
			while (j--)
			{
				p = paths[i][j];
				p.X = p.X / scale;
				p.Y = p.Y / scale;
			}
		}
	};

	ClipperLib.JS.ScaleUpPath = function (path, scale)
	{
		var i, p, round = Math.round;
		if (!scale) scale = 1;
		i = path.length;
		while (i--)
		{
			p = path[i];
			p.X = round(p.X * scale);
			p.Y = round(p.Y * scale);
		}
	};

	ClipperLib.JS.ScaleUpPaths = function (paths, scale)
	{
		var i, j, p, round = Math.round;
		if (!scale) scale = 1;
		i = paths.length;
		while (i--)
		{
			j = paths[i].length;
			while (j--)
			{
				p = paths[i][j];
				p.X = round(p.X * scale);
				p.Y = round(p.Y * scale);
			}
		}
	};

	/**
	* @constructor
	*/
	ClipperLib.ExPolygons = function ()
	{
		return [];
	}
	/**
	* @constructor
	*/
	ClipperLib.ExPolygon = function ()
	{
		this.outer = null;
		this.holes = null;
	};

	ClipperLib.JS.AddOuterPolyNodeToExPolygons = function (polynode, expolygons)
	{
		var ep = new ClipperLib.ExPolygon();
		ep.outer = polynode.Contour();
		var childs = polynode.Childs();
		var ilen = childs.length;
		ep.holes = new Array(ilen);
		var node, n, i, j, childs2, jlen;
		for (i = 0; i < ilen; i++)
		{
			node = childs[i];
			ep.holes[i] = node.Contour();
			//Add outer polygons contained by (nested within) holes ...
			for (j = 0, childs2 = node.Childs(), jlen = childs2.length; j < jlen; j++)
			{
				n = childs2[j];
				ClipperLib.JS.AddOuterPolyNodeToExPolygons(n, expolygons);
			}
		}
		expolygons.push(ep);
	};

	ClipperLib.JS.ExPolygonsToPaths = function (expolygons)
	{
		var a, i, alen, ilen;
		var paths = new ClipperLib.Paths();
		for (a = 0, alen = expolygons.length; a < alen; a++)
		{
			paths.push(expolygons[a].outer);
			for (i = 0, ilen = expolygons[a].holes.length; i < ilen; i++)
			{
				paths.push(expolygons[a].holes[i]);
			}
		}
		return paths;
	}
	ClipperLib.JS.PolyTreeToExPolygons = function (polytree)
	{
		var expolygons = new ClipperLib.ExPolygons();
		var node, i, childs, ilen;
		for (i = 0, childs = polytree.Childs(), ilen = childs.length; i < ilen; i++)
		{
			node = childs[i];
			ClipperLib.JS.AddOuterPolyNodeToExPolygons(node, expolygons);
		}
		return expolygons;
	};

})();

const alphabet={"writing":{"A":{"paths":[[[300,-5],[266,-3],[234,4],[204,14],[176,29],[149,48],[126,71],[105,97],[88,128],[74,161],[64,198],[58,237],[56,280],[56,280],[57,323],[61,365],[68,406],[77,446],[89,486],[104,524],[121,562],[141,597],[163,631],[188,663],[216,693],[245,720],[278,746],[313,770],[346,788],[380,804],[415,817],[453,828],[492,837],[532,843],[574,847],[618,848],[618,848],[641,848],[666,846],[691,844],[717,841],[742,837],[767,832],[790,827],[812,820],[812,820],[824,815],[833,806],[838,795],[840,780],[840,780],[839,767],[835,755],[829,743],[821,731],[810,721],[799,714],[788,709],[775,708],[775,708],[771,708],[768,708],[765,709],[763,709],[763,709],[738,715],[715,719],[693,723],[674,727],[655,729],[636,731],[616,732],[596,732],[596,732],[555,730],[516,725],[479,717],[444,705],[411,689],[380,671],[346,644],[316,615],[289,582],[266,547],[247,508],[234,474],[223,439],[214,403],[208,366],[204,329],[203,290],[203,290],[205,250],[211,215],[222,184],[237,159],[255,138],[275,124],[298,115],[324,112],[324,112],[354,115],[381,125],[407,140],[431,162],[449,184],[467,212],[483,244],[499,282],[515,324],[524,353],[534,385],[543,419],[553,456],[562,495],[571,537],[581,581],[590,628],[590,628],[594,641],[599,652],[606,660],[614,666],[624,670],[635,674],[648,675],[662,676],[662,676],[693,673],[715,665],[729,650],[733,630],[733,630],[733,626],[732,621],[731,616],[730,610],[730,610],[721,577],[713,543],[705,508],[697,472],[690,434],[683,396],[675,351],[669,311],[664,275],[662,244],[661,217],[661,217],[662,192],[665,170],[670,153],[677,139],[686,128],[697,120],[711,116],[726,114],[726,114],[742,115],[757,119],[772,126],[787,136],[802,148],[820,165],[839,185],[860,209],[860,209],[866,215],[873,220],[880,222],[887,223],[887,223],[893,222],[899,220],[903,216],[908,211],[911,204],[913,197],[915,188],[915,178],[915,178],[914,160],[910,143],[904,129],[896,116],[896,116],[872,88],[848,64],[824,43],[800,26],[775,12],[748,3],[718,-3],[685,-5],[685,-5],[652,-2],[622,5],[595,18],[572,36],[553,58],[537,84],[526,115],[518,150],[518,150],[495,109],[470,74],[442,46],[411,23],[377,8],[340,-2],[300,-5],[300,-5]]],"advance":786},"B":{"paths":[[[868,640],[864,599],[853,561],[834,526],[808,494],[782,470],[751,450],[716,432],[677,417],[633,405],[633,405],[662,395],[688,383],[709,367],[727,350],[741,330],[751,308],[757,285],[759,261],[759,261],[756,223],[747,187],[731,154],[710,124],[688,102],[663,82],[634,64],[601,48],[565,35],[532,25],[497,17],[460,11],[421,7],[380,4],[336,3],[336,3],[312,3],[291,4],[272,5],[256,6],[256,6],[254,-7],[250,-18],[242,-28],[232,-36],[220,-42],[206,-46],[190,-49],[173,-50],[173,-50],[156,-49],[143,-46],[132,-41],[124,-34],[118,-25],[114,-14],[112,-2],[112,13],[112,13],[115,48],[118,84],[121,120],[125,156],[130,193],[135,231],[141,268],[147,307],[154,345],[161,383],[168,420],[177,457],[185,494],[194,531],[203,567],[213,603],[213,603],[217,615],[224,624],[231,632],[241,638],[252,642],[265,646],[280,647],[296,648],[296,648],[323,646],[342,640],[353,629],[357,614],[357,614],[357,607],[356,599],[354,591],[351,582],[351,582],[342,554],[334,524],[325,490],[316,453],[308,413],[299,371],[292,333],[285,295],[279,258],[274,222],[270,186],[265,151],[262,116],[262,116],[285,114],[306,113],[324,112],[340,112],[340,112],[393,114],[440,118],[481,127],[516,138],[546,153],[574,174],[595,199],[607,226],[611,256],[611,256],[609,277],[602,297],[590,314],[574,330],[552,343],[523,353],[489,360],[448,363],[448,363],[439,364],[431,366],[425,369],[420,373],[417,378],[414,385],[413,393],[412,402],[412,402],[413,416],[415,428],[419,439],[424,449],[431,457],[441,463],[453,466],[468,468],[468,468],[503,470],[536,474],[567,481],[597,489],[624,499],[648,512],[669,526],[687,543],[701,560],[712,580],[718,601],[720,623],[720,623],[716,650],[706,675],[688,696],[663,715],[638,727],[608,736],[573,743],[533,747],[488,748],[488,748],[445,747],[404,744],[362,738],[321,730],[281,721],[242,709],[206,696],[172,682],[140,667],[111,651],[111,651],[96,643],[82,637],[69,633],[57,632],[57,632],[49,633],[41,635],[35,639],[30,645],[25,651],[22,659],[21,667],[20,676],[20,676],[21,688],[23,699],[26,710],[31,719],[38,728],[48,738],[63,749],[81,760],[81,760],[110,775],[140,790],[172,803],[206,815],[241,825],[278,835],[316,843],[354,850],[392,855],[431,859],[470,861],[509,862],[509,862],[559,861],[605,857],[647,851],[686,842],[721,831],[752,817],[779,801],[811,775],[836,746],[854,714],[864,678],[868,640],[868,640]]],"advance":827},"C":{"paths":[[[453,-5],[414,-4],[377,0],[342,6],[308,14],[276,25],[246,39],[212,57],[182,79],[155,104],[131,131],[111,162],[94,195],[81,230],[72,267],[66,307],[64,348],[64,348],[65,389],[69,429],[74,468],[82,505],[92,541],[105,576],[120,609],[139,646],[161,679],[185,710],[211,738],[239,763],[270,786],[302,805],[336,820],[370,832],[406,841],[443,846],[481,848],[481,848],[522,846],[559,839],[592,828],[621,812],[645,793],[670,763],[687,728],[698,689],[701,646],[701,646],[700,617],[696,591],[689,568],[680,548],[668,532],[653,520],[637,513],[618,511],[618,511],[605,512],[593,514],[583,518],[574,524],[567,531],[562,540],[559,550],[558,562],[558,562],[558,567],[559,575],[560,584],[562,595],[562,595],[565,609],[567,622],[568,633],[568,643],[568,643],[562,683],[544,711],[513,728],[471,734],[471,734],[438,731],[407,723],[375,710],[345,691],[316,667],[291,638],[268,604],[248,565],[235,530],[224,493],[217,453],[212,411],[211,366],[211,366],[214,320],[222,279],[235,242],[254,209],[278,181],[307,157],[342,139],[381,125],[426,118],[476,115],[476,115],[509,116],[541,119],[574,124],[608,132],[642,141],[678,152],[715,166],[755,182],[755,182],[762,185],[769,187],[775,188],[780,188],[780,188],[788,187],[794,185],[800,181],[804,176],[808,170],[810,162],[812,154],[812,145],[812,145],[808,117],[796,92],[775,72],[746,55],[746,55],[710,41],[674,28],[636,18],[599,10],[561,3],[524,-1],[488,-4],[453,-5],[453,-5]]],"advance":686},"D":{"paths":[[[308,-5],[278,-4],[246,-2],[213,1],[177,5],[177,5],[159,8],[143,13],[131,19],[122,26],[116,35],[111,47],[109,61],[109,78],[109,78],[112,112],[116,149],[121,189],[127,231],[134,275],[142,323],[150,364],[158,405],[166,445],[175,485],[185,525],[195,564],[205,603],[205,603],[209,615],[216,624],[223,632],[233,638],[244,642],[257,646],[272,647],[288,648],[288,648],[315,646],[334,640],[345,629],[349,614],[349,614],[349,607],[348,599],[346,591],[343,582],[343,582],[334,554],[326,523],[317,488],[308,451],[300,411],[291,368],[284,329],[277,292],[271,255],[266,218],[262,182],[257,146],[254,111],[254,111],[270,110],[286,109],[304,108],[322,108],[322,108],[370,110],[415,117],[456,127],[493,143],[527,162],[557,186],[584,214],[604,242],[621,271],[636,303],[648,338],[658,374],[665,413],[669,454],[670,497],[670,497],[667,542],[659,584],[646,620],[626,653],[602,681],[573,704],[539,723],[500,736],[457,743],[410,746],[410,746],[370,744],[330,740],[291,732],[252,721],[213,708],[177,692],[142,675],[110,655],[110,655],[103,651],[97,648],[89,647],[82,646],[82,646],[74,647],[67,650],[60,654],[55,661],[51,668],[48,677],[46,686],[45,696],[45,696],[46,707],[47,718],[50,727],[53,736],[58,743],[64,750],[71,757],[80,764],[80,764],[109,782],[139,798],[171,812],[206,825],[242,836],[279,844],[315,851],[351,856],[386,859],[421,860],[421,860],[461,859],[499,855],[535,849],[569,841],[601,830],[632,818],[666,799],[697,777],[724,752],[748,724],[769,693],[786,659],[800,622],[809,582],[815,540],[817,495],[817,495],[816,453],[812,412],[806,373],[797,335],[786,299],[773,264],[757,232],[735,195],[711,162],[683,132],[653,104],[619,79],[582,57],[548,41],[513,27],[475,15],[436,6],[395,0],[353,-4],[308,-5],[308,-5]]],"advance":836},"E":{"paths":[[[755,182],[762,185],[769,187],[775,188],[780,188],[780,188],[788,187],[794,185],[800,181],[804,176],[808,170],[810,162],[812,154],[812,145],[812,145],[811,131],[808,117],[804,105],[798,94],[789,84],[778,74],[764,65],[748,56],[748,56],[716,43],[680,31],[640,20],[595,12],[558,6],[520,1],[483,-2],[447,-4],[410,-5],[410,-5],[369,-4],[331,-2],[294,2],[260,8],[228,15],[199,24],[159,39],[125,57],[96,78],[73,102],[54,128],[41,155],[34,184],[31,215],[31,215],[34,256],[45,295],[62,330],[87,362],[111,384],[139,405],[172,422],[209,437],[250,449],[250,449],[222,459],[198,473],[177,489],[160,509],[146,531],[136,555],[130,579],[128,605],[128,605],[131,640],[139,673],[154,704],[174,733],[198,759],[227,782],[259,801],[296,818],[327,829],[360,837],[394,843],[429,847],[465,848],[465,848],[512,846],[554,839],[591,829],[624,814],[651,795],[678,766],[698,733],[709,697],[713,656],[713,656],[712,628],[708,603],[701,580],[692,561],[680,545],[665,533],[649,526],[630,524],[630,524],[617,525],[605,527],[595,531],[586,537],[579,544],[574,552],[571,562],[570,574],[570,574],[570,583],[571,592],[573,601],[575,611],[575,611],[577,626],[579,639],[580,649],[580,656],[580,656],[578,673],[573,689],[565,702],[553,715],[537,724],[517,731],[492,736],[463,737],[463,737],[423,735],[387,728],[355,717],[327,701],[305,681],[289,659],[279,633],[276,604],[276,604],[278,582],[286,561],[298,543],[315,527],[337,513],[365,503],[400,496],[440,493],[440,493],[450,492],[459,490],[466,487],[471,483],[475,478],[478,471],[479,463],[480,453],[480,453],[476,424],[465,403],[446,391],[420,386],[420,386],[380,384],[344,379],[312,372],[283,363],[257,352],[236,339],[218,325],[204,310],[193,293],[185,276],[181,258],[179,240],[179,240],[183,211],[194,186],[212,164],[237,147],[263,135],[294,126],[331,120],[373,116],[421,115],[421,115],[455,116],[489,118],[524,122],[560,127],[597,135],[641,145],[682,156],[720,169],[755,182],[755,182]]],"advance":686},"F":{"paths":[[[887,829],[900,826],[911,823],[919,818],[926,812],[930,805],[933,797],[935,788],[936,778],[936,778],[931,748],[918,728],[894,716],[862,714],[862,714],[827,717],[798,719],[768,722],[739,723],[710,725],[680,726],[650,727],[619,728],[587,728],[587,728],[542,728],[539,686],[535,646],[532,606],[528,567],[524,530],[521,493],[517,458],[517,458],[689,461],[706,460],[720,458],[731,454],[739,448],[744,441],[748,433],[750,423],[751,413],[751,413],[750,397],[746,383],[740,370],[731,360],[720,351],[707,345],[691,341],[674,340],[674,340],[503,340],[497,297],[489,245],[478,198],[464,156],[448,119],[429,88],[408,62],[378,37],[344,17],[307,3],[265,-5],[219,-8],[219,-8],[186,-6],[154,-1],[123,9],[94,22],[67,37],[45,54],[25,73],[10,93],[10,93],[5,102],[2,112],[0,122],[-1,134],[-1,134],[0,146],[2,157],[5,167],[11,176],[17,184],[23,190],[31,193],[39,194],[39,194],[45,194],[51,192],[57,190],[63,186],[69,181],[76,174],[83,166],[92,155],[92,155],[117,127],[146,108],[177,96],[211,92],[211,92],[238,95],[263,104],[286,118],[307,139],[324,165],[338,198],[349,238],[356,285],[356,285],[362,340],[314,340],[303,341],[293,343],[283,347],[275,353],[267,360],[262,369],[259,379],[258,390],[258,390],[259,405],[262,417],[267,428],[274,438],[283,445],[294,450],[306,453],[321,454],[321,454],[335,454],[349,454],[362,455],[376,455],[376,455],[379,487],[383,522],[387,558],[390,596],[394,636],[398,678],[402,722],[402,722],[352,716],[310,708],[276,699],[250,687],[231,673],[217,656],[209,636],[206,613],[206,613],[207,596],[211,580],[217,564],[226,548],[226,548],[229,544],[231,539],[232,535],[232,530],[232,530],[231,521],[227,513],[221,506],[212,499],[202,493],[191,488],[179,486],[167,485],[167,485],[154,486],[142,489],[131,494],[121,501],[121,501],[115,507],[109,516],[104,528],[98,542],[93,558],[90,575],[88,592],[87,611],[87,611],[91,650],[101,686],[119,718],[144,746],[176,770],[215,791],[244,803],[277,813],[313,822],[351,830],[392,836],[437,841],[484,844],[534,846],[587,847],[587,847],[629,847],[670,846],[709,844],[747,843],[784,840],[820,837],[854,833],[887,829],[887,829]]],"advance":712},"G":{"paths":[[[892,221],[898,220],[904,218],[908,214],[913,209],[916,202],[918,194],[920,186],[920,177],[920,177],[920,166],[918,157],[916,148],[913,141],[909,135],[904,129],[898,123],[891,118],[891,118],[869,104],[844,86],[815,67],[781,44],[744,18],[703,-10],[703,-10],[694,-55],[685,-98],[674,-138],[664,-177],[653,-213],[641,-247],[628,-279],[615,-308],[602,-336],[576,-379],[547,-412],[516,-436],[482,-450],[445,-455],[445,-455],[421,-453],[399,-447],[379,-437],[362,-423],[348,-407],[338,-387],[332,-365],[330,-341],[330,-341],[331,-317],[335,-294],[342,-270],[351,-246],[364,-221],[381,-194],[403,-166],[430,-135],[450,-114],[473,-91],[499,-67],[527,-43],[558,-17],[592,9],[592,9],[595,28],[556,14],[517,3],[478,-3],[440,-5],[440,-5],[396,-3],[355,2],[315,11],[278,23],[243,39],[211,57],[181,79],[155,104],[131,131],[111,162],[94,195],[81,230],[72,267],[66,307],[64,348],[64,348],[65,390],[69,430],[74,469],[82,506],[93,542],[105,576],[120,610],[140,646],[162,680],[187,710],[214,738],[243,763],[275,786],[308,805],[343,820],[379,832],[416,841],[455,846],[495,848],[495,848],[539,846],[579,839],[614,828],[645,813],[671,794],[696,764],[714,730],[725,692],[729,649],[729,649],[728,621],[724,596],[717,574],[708,555],[696,539],[681,528],[665,521],[646,519],[646,519],[633,520],[622,522],[611,526],[603,532],[595,539],[590,548],[587,557],[586,568],[586,568],[586,574],[587,582],[588,591],[590,602],[590,602],[593,615],[595,627],[596,637],[596,646],[596,646],[594,666],[590,683],[582,698],[571,711],[556,721],[536,728],[513,733],[485,734],[485,734],[449,731],[415,724],[381,710],[350,692],[320,668],[293,640],[270,606],[249,567],[235,532],[225,494],[217,454],[213,411],[211,366],[211,366],[214,320],[221,279],[235,242],[253,209],[277,181],[305,157],[338,139],[376,125],[419,118],[466,115],[466,115],[501,117],[537,123],[573,132],[610,146],[610,146],[624,268],[522,268],[509,269],[497,271],[487,276],[479,282],[472,289],[468,299],[465,312],[464,326],[464,326],[465,339],[468,351],[472,361],[479,370],[487,377],[497,382],[507,385],[519,386],[519,386],[706,386],[717,385],[726,382],[735,378],[743,372],[749,363],[753,354],[754,343],[754,330],[754,330],[752,309],[748,278],[742,236],[734,185],[734,185],[723,109],[754,132],[785,154],[814,175],[842,195],[869,213],[869,213],[875,217],[881,219],[887,221],[892,221],[892,221]],[[456,-358],[469,-354],[483,-343],[498,-325],[513,-299],[525,-273],[537,-240],[549,-202],[560,-159],[571,-109],[571,-109],[536,-141],[506,-171],[481,-199],[462,-226],[447,-252],[436,-276],[430,-298],[428,-319],[428,-319],[430,-336],[435,-348],[444,-356],[456,-358],[456,-358]]],"advance":811},"H":{"paths":[[[974,223],[980,222],[986,220],[990,216],[995,211],[998,204],[1000,197],[1002,188],[1002,178],[1002,178],[1001,160],[997,143],[991,129],[983,116],[983,116],[950,79],[916,49],[881,25],[845,8],[809,-2],[772,-5],[772,-5],[735,-2],[701,7],[670,22],[642,43],[617,70],[599,97],[585,127],[574,161],[565,199],[561,240],[559,285],[559,285],[559,302],[560,319],[561,336],[562,353],[562,353],[528,347],[493,343],[456,338],[418,335],[418,335],[394,333],[374,332],[359,331],[347,330],[347,330],[341,300],[334,268],[327,234],[319,198],[310,161],[301,121],[291,80],[291,80],[278,42],[261,15],[238,-2],[211,-7],[211,-7],[183,-3],[163,8],[151,26],[147,51],[147,51],[147,58],[148,67],[150,76],[152,87],[152,87],[163,132],[173,174],[183,214],[191,251],[199,286],[206,319],[206,319],[158,317],[143,318],[130,320],[119,323],[110,329],[103,335],[99,344],[96,354],[95,366],[95,366],[96,381],[100,395],[106,406],[114,415],[125,421],[139,427],[157,430],[177,432],[177,432],[230,434],[238,479],[244,521],[250,558],[253,592],[255,622],[256,649],[256,649],[255,671],[253,689],[248,703],[242,713],[234,720],[226,726],[216,729],[205,730],[205,730],[176,725],[146,711],[115,688],[81,655],[47,613],[47,613],[40,606],[33,600],[26,597],[18,596],[18,596],[11,597],[5,599],[-1,603],[-6,609],[-10,616],[-13,624],[-15,632],[-16,642],[-16,642],[-14,658],[-10,674],[-2,691],[9,708],[9,708],[32,737],[59,764],[88,787],[120,809],[154,826],[188,838],[222,846],[256,848],[256,848],[287,845],[314,837],[337,823],[357,804],[372,778],[383,747],[390,709],[392,665],[392,665],[391,636],[389,603],[386,567],[381,528],[375,486],[368,440],[368,440],[466,445],[496,447],[525,449],[550,452],[574,455],[574,455],[581,491],[588,527],[597,562],[606,595],[617,629],[629,661],[645,698],[661,732],[680,763],[700,792],[721,817],[749,843],[779,862],[811,873],[844,877],[844,877],[868,875],[889,867],[907,855],[923,838],[936,816],[945,792],[950,764],[952,734],[952,734],[950,690],[944,649],[933,610],[919,574],[900,540],[877,509],[850,480],[818,454],[783,430],[743,409],[699,390],[699,390],[698,370],[697,349],[696,328],[696,307],[696,307],[698,258],[703,217],[711,184],[722,158],[736,139],[753,125],[773,117],[795,114],[795,114],[815,115],[834,119],[853,126],[870,136],[888,148],[906,165],[926,185],[947,209],[947,209],[953,215],[960,220],[967,222],[974,223],[974,223]],[[839,790],[828,788],[816,780],[805,768],[793,750],[780,728],[769,703],[757,674],[746,641],[736,606],[726,569],[718,530],[711,490],[711,490],[748,508],[781,530],[807,555],[829,584],[846,617],[858,654],[865,695],[867,741],[867,741],[867,752],[865,762],[863,770],[859,777],[855,783],[850,787],[845,789],[839,790],[839,790]]],"advance":873},"I":{"paths":[[[494,842],[507,841],[518,839],[529,835],[538,830],[546,823],[552,816],[555,808],[556,799],[556,799],[555,784],[551,770],[545,758],[536,748],[525,739],[512,733],[496,729],[479,728],[479,728],[452,728],[428,728],[408,727],[391,727],[391,727],[389,716],[386,694],[380,662],[373,619],[373,619],[365,571],[359,533],[354,505],[351,488],[351,488],[330,357],[323,309],[316,264],[310,222],[305,182],[300,145],[295,111],[295,111],[306,111],[320,112],[335,112],[352,112],[352,112],[376,111],[397,109],[412,104],[424,98],[432,90],[438,81],[442,69],[443,56],[443,56],[442,44],[438,32],[431,22],[423,12],[411,4],[398,-1],[382,-5],[365,-6],[365,-6],[351,-6],[333,-5],[311,-5],[286,-4],[286,-4],[263,-3],[245,-2],[230,-2],[220,-2],[220,-2],[188,-3],[154,-5],[119,-8],[82,-13],[82,-13],[67,-15],[54,-17],[43,-18],[35,-18],[35,-18],[24,-17],[15,-15],[6,-11],[-2,-6],[-9,1],[-13,9],[-16,18],[-17,29],[-17,29],[-15,46],[-9,61],[1,74],[15,85],[33,94],[54,100],[78,104],[105,106],[105,106],[152,107],[155,129],[163,180],[170,225],[176,266],[181,301],[186,330],[190,355],[190,355],[212,486],[219,525],[225,564],[231,604],[237,644],[243,684],[248,725],[248,725],[164,724],[147,725],[134,727],[123,730],[115,736],[109,742],[104,749],[102,758],[101,768],[101,768],[107,798],[126,820],[156,835],[199,841],[199,841],[223,842],[250,843],[279,843],[311,843],[311,843],[494,842]]],"advance":495},"J":{"paths":[[[766,767],[765,753],[763,741],[759,730],[754,722],[746,715],[737,711],[726,708],[713,707],[713,707],[712,695],[710,678],[707,658],[704,634],[704,634],[700,603],[696,580],[694,564],[693,556],[693,556],[683,488],[672,424],[660,363],[647,306],[633,253],[618,203],[601,157],[584,115],[565,77],[546,42],[525,11],[504,-17],[481,-41],[457,-61],[432,-78],[406,-90],[379,-100],[351,-105],[322,-107],[322,-107],[283,-104],[248,-95],[218,-81],[193,-60],[172,-35],[158,-7],[149,24],[146,58],[146,58],[149,100],[158,139],[173,178],[194,214],[221,249],[254,283],[282,306],[312,329],[345,351],[379,372],[416,391],[454,410],[495,427],[538,444],[538,444],[543,479],[548,511],[552,542],[555,571],[555,571],[573,722],[544,725],[515,727],[488,728],[461,728],[461,728],[408,727],[361,724],[320,718],[285,711],[256,701],[227,685],[207,666],[194,641],[190,613],[190,613],[191,598],[195,582],[201,565],[210,548],[210,548],[213,543],[215,538],[216,532],[216,527],[216,527],[215,517],[211,507],[204,498],[195,490],[184,482],[172,477],[160,474],[148,473],[148,473],[133,475],[120,480],[108,488],[99,500],[99,500],[87,524],[78,550],[73,577],[71,607],[71,607],[74,645],[83,680],[97,712],[118,740],[144,765],[176,787],[214,805],[258,820],[307,832],[363,840],[424,845],[491,847],[491,847],[531,846],[569,844],[607,841],[642,836],[676,830],[709,823],[709,823],[734,814],[752,802],[762,786],[766,767],[766,767]],[[335,0],[360,5],[384,19],[409,42],[433,74],[447,97],[460,125],[473,158],[485,195],[497,236],[508,282],[519,333],[519,333],[468,309],[423,283],[383,256],[350,228],[323,199],[302,169],[287,138],[278,105],[275,71],[275,71],[276,55],[279,41],[284,29],[291,19],[300,10],[310,5],[322,1],[335,0],[335,0]]],"advance":743},"K":{"paths":[[[1038,223],[1044,222],[1050,220],[1054,216],[1059,211],[1062,204],[1064,197],[1066,188],[1066,178],[1066,178],[1065,160],[1061,143],[1055,129],[1047,116],[1047,116],[1023,89],[999,65],[974,44],[950,27],[924,13],[897,3],[866,-3],[834,-5],[834,-5],[799,-2],[767,6],[738,19],[713,39],[690,63],[668,94],[646,131],[625,174],[625,174],[611,205],[598,232],[586,254],[576,273],[566,288],[556,300],[547,311],[537,319],[527,325],[516,329],[503,333],[489,335],[489,335],[478,261],[470,216],[460,175],[447,138],[432,106],[416,78],[397,55],[370,32],[341,15],[308,2],[271,-5],[230,-8],[230,-8],[196,-6],[165,0],[135,11],[108,26],[83,43],[62,64],[46,86],[33,111],[33,111],[30,120],[28,130],[26,140],[26,150],[26,150],[27,165],[30,178],[34,191],[40,202],[48,212],[56,219],[66,223],[76,224],[76,224],[82,224],[88,222],[93,220],[98,218],[102,214],[107,209],[111,202],[115,195],[115,195],[130,168],[144,146],[157,128],[170,114],[182,104],[196,97],[211,92],[228,91],[228,91],[247,93],[265,100],[282,112],[297,128],[310,148],[321,174],[330,204],[337,240],[337,240],[351,335],[335,335],[324,336],[315,338],[306,342],[299,348],[293,355],[289,364],[287,373],[286,384],[286,384],[287,396],[289,407],[294,417],[300,426],[307,432],[315,437],[323,440],[333,441],[333,441],[366,441],[369,464],[372,483],[374,498],[376,509],[376,509],[407,734],[394,735],[382,736],[370,737],[358,737],[358,737],[318,735],[283,730],[254,720],[229,708],[210,691],[196,672],[188,649],[185,623],[185,623],[185,611],[186,600],[188,591],[191,583],[193,575],[197,566],[201,557],[205,548],[205,548],[207,544],[208,540],[209,535],[209,530],[209,530],[208,519],[204,509],[197,500],[189,492],[178,484],[167,479],[155,476],[143,475],[143,475],[128,477],[115,482],[105,491],[96,503],[96,503],[83,530],[74,558],[68,587],[66,617],[66,617],[68,648],[75,677],[85,705],[101,732],[120,757],[144,779],[172,798],[205,816],[234,827],[266,836],[301,842],[338,846],[378,847],[378,847],[400,847],[421,846],[441,844],[461,842],[480,839],[500,835],[521,829],[543,823],[543,823],[564,814],[580,802],[589,786],[592,767],[592,767],[589,743],[580,726],[566,715],[545,712],[545,712],[506,443],[544,449],[579,460],[612,474],[643,493],[671,516],[697,544],[717,570],[737,599],[755,631],[773,665],[789,702],[805,742],[819,784],[819,784],[824,797],[831,809],[840,819],[850,827],[861,834],[874,838],[888,841],[904,842],[904,842],[917,841],[929,839],[939,835],[948,830],[954,823],[959,814],[962,805],[963,794],[963,794],[963,790],[962,785],[961,778],[959,771],[959,771],[946,731],[931,693],[915,657],[898,623],[880,591],[860,562],[839,534],[816,509],[785,478],[752,452],[719,428],[684,409],[649,392],[613,380],[613,380],[631,375],[648,369],[662,361],[676,353],[687,343],[698,333],[708,321],[717,309],[726,294],[735,277],[745,257],[756,235],[756,235],[771,204],[786,179],[800,158],[814,142],[828,129],[843,121],[860,116],[877,114],[877,114],[893,115],[908,119],[923,126],[938,136],[953,148],[971,165],[990,185],[1011,209],[1011,209],[1017,215],[1024,220],[1031,222],[1038,223],[1038,223]]],"advance":937},"L":{"paths":[[[774,223],[780,222],[786,220],[790,216],[795,211],[798,204],[800,197],[802,188],[802,178],[802,178],[801,160],[797,143],[791,129],[783,116],[783,116],[755,85],[728,59],[701,38],[675,22],[647,10],[617,2],[584,-3],[548,-5],[548,-5],[523,-4],[498,-2],[475,2],[452,8],[429,15],[403,24],[375,35],[345,47],[345,47],[317,59],[289,70],[262,79],[235,88],[235,88],[213,55],[186,28],[155,10],[121,-1],[82,-5],[82,-5],[55,-3],[32,1],[11,9],[-7,21],[-22,34],[-33,50],[-39,67],[-41,86],[-41,86],[-38,109],[-29,131],[-15,150],[6,168],[31,182],[61,192],[94,198],[131,200],[131,200],[144,200],[162,491],[165,530],[171,565],[178,598],[187,629],[198,656],[214,687],[234,716],[256,743],[281,767],[281,767],[305,786],[330,802],[357,816],[386,828],[416,836],[447,843],[478,847],[511,848],[511,848],[552,846],[589,839],[623,828],[652,812],[677,792],[702,762],[721,728],[731,689],[735,646],[735,646],[734,617],[730,591],[723,568],[713,548],[701,531],[687,519],[670,512],[652,510],[652,510],[639,511],[627,513],[617,518],[608,524],[601,531],[596,540],[593,550],[592,562],[592,562],[592,567],[593,575],[594,584],[596,595],[596,595],[599,609],[601,622],[602,634],[602,645],[602,645],[600,665],[596,683],[588,698],[578,712],[564,722],[547,730],[526,734],[503,736],[503,736],[462,732],[425,722],[394,704],[367,679],[349,653],[334,622],[322,586],[313,545],[306,498],[306,498],[283,271],[280,248],[277,226],[274,206],[270,188],[270,188],[304,182],[342,174],[384,164],[430,153],[430,153],[456,147],[480,141],[499,137],[516,133],[531,130],[544,129],[557,127],[569,127],[569,127],[597,128],[623,132],[647,138],[669,147],[689,158],[709,172],[728,189],[747,209],[747,209],[753,215],[760,220],[767,222],[774,223],[774,223]]],"advance":673},"M":{"paths":[[[232,-5],[215,-4],[200,-1],[188,4],[179,12],[172,22],[167,35],[164,53],[163,74],[163,74],[163,91],[165,109],[167,130],[170,154],[173,180],[178,211],[184,247],[191,287],[191,287],[198,331],[205,373],[211,414],[217,453],[223,490],[227,525],[232,559],[232,559],[236,594],[239,625],[240,654],[241,679],[241,679],[239,699],[233,713],[222,721],[208,724],[208,724],[194,722],[179,717],[163,709],[146,698],[127,682],[107,663],[87,640],[65,613],[65,613],[58,605],[50,599],[42,595],[34,594],[34,594],[27,595],[21,597],[15,602],[10,608],[5,614],[2,622],[0,630],[-1,638],[-1,638],[-1,646],[1,654],[3,662],[6,671],[9,679],[14,688],[20,698],[27,708],[27,708],[52,740],[78,767],[105,791],[134,812],[164,827],[193,839],[223,846],[252,848],[252,848],[278,846],[301,839],[320,828],[337,813],[349,794],[359,770],[364,743],[366,711],[366,711],[366,697],[365,682],[363,665],[361,648],[359,630],[356,614],[354,600],[352,588],[350,577],[349,569],[347,561],[346,556],[346,556],[363,601],[380,641],[397,678],[416,710],[435,739],[454,763],[474,784],[503,807],[533,825],[564,838],[597,845],[630,848],[630,848],[661,845],[688,837],[712,822],[733,802],[749,777],[761,747],[768,712],[770,672],[770,672],[769,655],[768,635],[765,614],[761,590],[761,590],[778,634],[796,673],[815,709],[835,739],[856,766],[878,788],[913,814],[950,833],[990,844],[1032,848],[1032,848],[1065,845],[1094,837],[1119,823],[1140,803],[1156,778],[1168,749],[1175,715],[1177,677],[1177,677],[1176,654],[1174,628],[1170,600],[1164,570],[1164,570],[1103,284],[1099,260],[1096,238],[1094,217],[1093,198],[1093,198],[1094,178],[1098,161],[1104,147],[1113,135],[1123,126],[1136,119],[1150,115],[1167,114],[1167,114],[1183,115],[1200,120],[1216,126],[1232,136],[1248,149],[1266,165],[1285,185],[1306,209],[1306,209],[1312,215],[1319,220],[1326,222],[1333,223],[1333,223],[1339,222],[1345,220],[1349,216],[1354,211],[1357,204],[1359,197],[1361,188],[1361,178],[1361,178],[1360,160],[1356,143],[1350,129],[1342,116],[1342,116],[1316,87],[1290,62],[1265,41],[1239,24],[1213,11],[1187,2],[1160,-3],[1132,-5],[1132,-5],[1092,-2],[1056,8],[1025,23],[999,46],[978,73],[963,105],[954,141],[951,181],[951,181],[952,207],[955,237],[960,271],[966,309],[975,352],[975,352],[1015,535],[1016,540],[1018,548],[1020,556],[1022,567],[1024,578],[1027,589],[1028,600],[1030,611],[1031,621],[1032,631],[1033,641],[1033,651],[1033,651],[1032,667],[1030,682],[1025,694],[1020,704],[1012,711],[1003,717],[993,720],[981,721],[981,721],[957,717],[933,706],[908,687],[883,661],[865,638],[849,611],[832,580],[816,545],[800,504],[785,460],[774,428],[765,394],[755,357],[747,319],[738,279],[730,236],[723,191],[716,145],[709,96],[709,96],[705,68],[699,46],[693,28],[685,16],[674,7],[662,0],[646,-4],[628,-5],[628,-5],[612,-4],[599,-1],[587,4],[579,11],[572,21],[567,34],[564,51],[563,71],[563,71],[564,93],[566,118],[569,147],[574,179],[580,213],[587,251],[594,291],[602,335],[602,335],[613,393],[622,445],[630,492],[637,534],[642,570],[645,601],[647,627],[648,647],[648,647],[647,665],[644,680],[640,693],[634,703],[625,711],[615,717],[604,720],[590,721],[590,721],[565,718],[540,707],[515,690],[489,666],[472,645],[455,619],[438,589],[421,553],[404,513],[388,469],[378,439],[368,408],[359,375],[351,339],[342,302],[334,263],[326,222],[319,178],[312,133],[305,86],[305,86],[301,62],[296,43],[291,27],[285,15],[276,6],[265,0],[250,-4],[232,-5],[232,-5]]],"advance":1232},"N":{"paths":[[[232,-5],[215,-4],[200,-1],[188,4],[179,12],[172,22],[167,35],[164,53],[163,74],[163,74],[163,90],[165,108],[166,128],[169,149],[173,174],[177,204],[183,240],[190,282],[190,282],[192,293],[195,312],[200,341],[206,380],[211,414],[217,449],[222,485],[226,522],[231,559],[231,559],[235,597],[239,629],[240,657],[241,679],[241,679],[239,699],[233,713],[222,721],[208,724],[208,724],[195,722],[180,717],[163,709],[146,698],[126,682],[107,663],[86,640],[65,613],[65,613],[58,605],[50,599],[42,595],[34,594],[34,594],[27,595],[21,597],[15,602],[10,608],[5,614],[2,622],[0,630],[-1,638],[-1,638],[-1,646],[1,655],[2,663],[5,671],[9,679],[14,688],[20,697],[27,708],[27,708],[52,740],[79,767],[107,791],[136,812],[166,827],[198,839],[229,846],[262,848],[262,848],[288,846],[310,840],[329,829],[345,814],[357,795],[365,772],[370,746],[372,715],[372,715],[371,690],[369,660],[366,627],[362,589],[356,547],[356,547],[371,588],[387,626],[404,661],[422,693],[441,722],[462,748],[483,772],[515,799],[549,820],[585,836],[623,845],[664,848],[664,848],[702,845],[736,836],[764,822],[788,802],[806,776],[819,747],[826,714],[829,677],[829,677],[828,654],[826,628],[822,600],[816,570],[816,570],[755,284],[751,260],[748,238],[746,217],[745,198],[745,198],[746,178],[750,161],[756,147],[765,135],[775,126],[788,119],[802,115],[819,114],[819,114],[835,115],[852,120],[868,126],[884,136],[900,149],[918,165],[937,185],[958,209],[958,209],[964,215],[971,220],[978,222],[985,223],[985,223],[991,222],[997,220],[1001,216],[1006,211],[1009,204],[1011,197],[1013,188],[1013,178],[1013,178],[1012,160],[1008,143],[1002,129],[994,116],[994,116],[968,87],[942,62],[917,41],[891,24],[865,11],[839,2],[812,-3],[784,-5],[784,-5],[744,-2],[708,8],[677,23],[651,46],[630,73],[615,105],[606,141],[603,181],[603,181],[603,198],[604,216],[606,234],[609,253],[612,274],[616,297],[621,323],[627,352],[627,352],[667,535],[668,540],[670,548],[672,556],[674,567],[676,578],[679,589],[680,600],[682,611],[683,621],[684,631],[685,641],[685,651],[685,651],[684,666],[681,680],[675,692],[667,702],[657,710],[645,716],[632,720],[616,721],[616,721],[586,717],[556,705],[526,685],[496,657],[476,633],[457,606],[438,573],[420,537],[402,496],[385,451],[374,418],[363,383],[353,347],[344,308],[335,268],[327,225],[319,181],[312,134],[305,86],[305,86],[301,62],[296,43],[291,27],[285,15],[276,6],[265,0],[250,-4],[232,-5],[232,-5]]],"advance":884},"O":{"paths":[[[380,-5],[337,-2],[295,5],[256,18],[220,35],[186,57],[155,84],[129,116],[106,153],[91,185],[79,219],[71,256],[66,296],[64,338],[64,338],[65,381],[69,422],[74,462],[82,500],[92,537],[105,572],[120,606],[139,643],[161,677],[185,709],[211,737],[240,763],[271,785],[303,804],[336,820],[371,832],[407,841],[444,846],[482,848],[482,848],[525,846],[567,838],[606,826],[643,808],[676,786],[707,759],[733,727],[756,691],[771,658],[783,624],[791,587],[796,547],[798,505],[798,505],[797,462],[793,421],[788,381],[780,343],[770,306],[757,271],[743,237],[723,200],[701,166],[677,134],[651,106],[622,80],[592,58],[559,39],[526,23],[491,11],[455,2],[418,-3],[380,-5],[380,-5]],[[390,113],[428,116],[463,125],[497,140],[528,161],[556,187],[580,218],[601,254],[619,295],[631,330],[639,367],[646,405],[650,446],[651,488],[651,488],[649,533],[643,574],[633,610],[619,642],[601,669],[574,695],[544,715],[510,726],[472,730],[472,730],[435,727],[400,718],[367,703],[336,683],[308,656],[284,626],[262,590],[244,550],[232,514],[223,477],[216,438],[212,398],[211,355],[211,355],[213,310],[219,269],[229,233],[243,201],[261,175],[288,148],[318,128],[352,117],[390,113],[390,113]]],"advance":816},"P":{"paths":[[[823,596],[820,554],[812,515],[798,476],[779,440],[760,413],[737,387],[712,364],[683,343],[651,324],[616,307],[579,294],[539,283],[496,276],[451,271],[451,271],[408,30],[395,-20],[374,-59],[347,-87],[313,-103],[272,-109],[272,-109],[242,-107],[213,-100],[186,-89],[160,-73],[135,-53],[113,-27],[94,2],[77,37],[66,68],[57,102],[51,138],[47,177],[46,219],[46,219],[47,263],[49,306],[53,348],[59,387],[66,426],[75,462],[86,498],[98,531],[112,564],[131,602],[153,639],[176,672],[201,702],[228,729],[257,754],[288,776],[320,794],[352,810],[386,823],[421,833],[457,840],[493,845],[531,846],[531,846],[576,844],[618,838],[656,827],[691,813],[721,795],[748,774],[771,750],[790,724],[804,694],[815,663],[821,631],[823,596],[823,596]],[[469,374],[517,383],[559,397],[594,416],[623,440],[645,469],[661,504],[671,543],[674,587],[674,587],[671,618],[663,647],[650,672],[631,695],[606,713],[575,726],[539,733],[496,736],[496,736],[456,733],[418,726],[382,713],[348,694],[317,671],[292,648],[269,622],[249,593],[230,562],[213,528],[199,491],[187,457],[178,422],[171,386],[165,348],[160,309],[158,269],[157,227],[157,227],[158,197],[160,169],[164,142],[170,117],[176,94],[184,74],[192,57],[202,43],[211,31],[221,23],[230,18],[239,16],[239,16],[251,20],[261,33],[270,55],[277,85],[277,85],[310,274],[293,277],[282,278],[276,279],[276,279],[276,279],[262,282],[251,286],[243,291],[237,298],[233,305],[230,313],[229,322],[228,332],[228,332],[229,342],[231,352],[235,360],[241,367],[247,373],[255,377],[265,379],[275,380],[275,380],[280,380],[284,380],[287,379],[290,379],[290,379],[301,377],[311,376],[320,375],[327,374],[327,374],[332,401],[337,432],[343,465],[349,502],[356,541],[364,583],[364,583],[368,599],[374,612],[382,623],[392,632],[403,638],[415,642],[428,645],[442,646],[442,646],[457,645],[470,643],[481,639],[490,634],[496,626],[500,617],[503,607],[504,594],[504,594],[504,586],[504,580],[503,573],[502,568],[502,568],[469,374]]],"advance":805},"Q":{"paths":[[[860,-96],[865,-97],[869,-99],[872,-102],[876,-106],[878,-112],[880,-119],[881,-126],[881,-134],[881,-134],[880,-150],[877,-166],[871,-181],[864,-197],[864,-197],[846,-226],[825,-252],[801,-274],[775,-292],[747,-307],[718,-318],[690,-324],[661,-326],[661,-326],[633,-325],[607,-321],[583,-316],[562,-307],[543,-297],[525,-284],[509,-270],[494,-252],[480,-233],[467,-210],[453,-185],[440,-156],[440,-156],[427,-127],[415,-102],[405,-81],[396,-63],[387,-49],[378,-37],[368,-27],[359,-19],[349,-12],[337,-7],[324,-2],[310,1],[310,1],[267,12],[228,29],[192,51],[160,78],[132,111],[111,142],[94,175],[81,212],[72,251],[66,293],[64,338],[64,338],[65,381],[69,422],[74,462],[82,500],[92,537],[105,572],[120,606],[139,643],[161,677],[185,709],[211,737],[240,763],[271,785],[303,804],[336,820],[371,832],[407,841],[444,846],[482,848],[482,848],[525,846],[567,838],[606,826],[643,808],[676,786],[707,759],[733,727],[756,691],[771,658],[783,624],[791,587],[796,547],[798,505],[798,505],[797,464],[794,424],[789,385],[781,348],[772,312],[760,278],[744,239],[725,203],[704,169],[681,138],[655,110],[627,85],[598,63],[567,44],[535,28],[501,15],[501,15],[513,7],[524,-2],[535,-13],[545,-26],[554,-41],[564,-59],[574,-80],[584,-104],[584,-104],[596,-130],[608,-152],[620,-170],[634,-184],[648,-194],[663,-202],[680,-206],[699,-208],[699,-208],[715,-207],[732,-202],[747,-195],[763,-185],[779,-172],[796,-156],[814,-136],[833,-112],[833,-112],[839,-105],[846,-100],[853,-97],[860,-96],[860,-96]],[[390,113],[428,116],[463,125],[497,140],[528,161],[556,187],[580,218],[601,254],[619,295],[631,330],[639,367],[646,405],[650,446],[651,488],[651,488],[649,533],[643,574],[633,610],[619,642],[601,669],[574,695],[544,715],[510,726],[472,730],[472,730],[435,727],[400,718],[367,703],[337,682],[308,655],[284,624],[262,588],[244,548],[232,513],[223,476],[216,438],[212,397],[211,355],[211,355],[213,310],[219,269],[229,233],[243,201],[261,175],[288,148],[318,128],[352,117],[390,113],[390,113]]],"advance":816},"R":{"paths":[[[981,223],[987,222],[993,220],[997,216],[1002,211],[1005,204],[1007,197],[1009,188],[1009,178],[1009,178],[1008,160],[1004,143],[998,129],[990,116],[990,116],[966,89],[942,65],[917,44],[893,27],[867,13],[840,3],[809,-3],[777,-5],[777,-5],[746,-3],[717,4],[690,15],[667,30],[644,51],[622,78],[601,111],[580,150],[580,150],[564,182],[551,209],[538,232],[528,251],[519,266],[509,278],[500,289],[491,297],[481,303],[470,308],[458,312],[445,314],[445,314],[442,298],[437,271],[431,232],[422,182],[422,182],[418,159],[416,142],[413,129],[412,121],[412,121],[406,92],[397,67],[386,46],[372,28],[355,13],[334,3],[310,-3],[281,-5],[281,-5],[248,-3],[218,5],[189,17],[163,35],[138,56],[117,82],[98,111],[83,145],[71,181],[62,220],[57,261],[55,305],[55,305],[56,346],[59,386],[63,425],[70,462],[78,497],[88,531],[100,564],[114,595],[134,634],[158,670],[184,703],[212,732],[244,758],[278,782],[314,801],[351,817],[391,830],[433,839],[476,844],[521,846],[521,846],[567,844],[609,839],[648,830],[682,817],[712,801],[739,783],[761,761],[779,737],[792,711],[802,683],[808,653],[810,622],[810,622],[808,594],[803,567],[795,539],[784,513],[769,487],[750,462],[729,439],[704,418],[676,399],[645,382],[612,368],[575,357],[575,357],[598,350],[618,340],[635,329],[649,315],[662,299],[675,279],[688,256],[701,230],[701,230],[715,202],[729,178],[743,158],[757,142],[771,130],[786,121],[803,116],[820,114],[820,114],[836,115],[851,119],[866,126],[881,136],[896,148],[914,165],[933,185],[954,209],[954,209],[960,215],[967,220],[974,222],[981,223],[981,223]],[[280,165],[307,315],[291,316],[278,319],[268,324],[261,331],[255,339],[251,348],[249,357],[248,367],[248,367],[249,378],[252,389],[257,397],[264,405],[272,411],[280,416],[289,418],[299,419],[299,419],[324,419],[330,457],[336,493],[342,527],[348,559],[354,588],[354,588],[364,616],[382,637],[406,649],[438,653],[438,653],[463,650],[481,640],[491,624],[495,602],[495,602],[495,597],[495,592],[494,588],[494,585],[494,585],[464,419],[490,422],[516,427],[540,435],[563,445],[584,458],[603,473],[619,490],[634,509],[645,530],[653,553],[658,577],[660,602],[660,602],[657,632],[649,658],[636,681],[617,701],[593,717],[564,728],[530,735],[491,737],[491,737],[453,735],[417,729],[382,720],[350,706],[320,689],[291,667],[266,642],[243,613],[223,581],[205,545],[192,512],[182,476],[174,439],[169,399],[165,357],[164,312],[164,312],[165,281],[167,253],[171,226],[177,202],[184,180],[192,162],[200,146],[209,133],[218,123],[228,116],[236,111],[245,110],[245,110],[251,111],[257,113],[262,117],[267,123],[271,131],[274,140],[277,152],[280,165],[280,165]]],"advance":880},"S":{"paths":[[[327,-8],[284,-7],[244,-2],[207,5],[173,14],[142,27],[114,43],[85,65],[63,91],[47,122],[37,158],[34,197],[34,197],[35,223],[39,246],[45,265],[53,281],[64,294],[77,303],[92,308],[109,310],[109,310],[122,309],[134,307],[144,302],[153,296],[160,289],[166,280],[169,271],[170,260],[170,260],[170,250],[169,241],[168,233],[167,225],[167,225],[167,223],[167,220],[166,216],[166,211],[165,206],[164,201],[164,195],[164,190],[164,190],[167,169],[175,151],[190,135],[210,123],[235,113],[264,107],[298,102],[337,101],[337,101],[377,103],[413,109],[444,118],[470,132],[491,148],[506,168],[515,191],[518,217],[518,217],[517,233],[513,249],[506,263],[496,276],[484,287],[471,298],[457,308],[441,317],[423,325],[401,335],[376,345],[348,357],[348,357],[311,372],[278,386],[249,400],[223,414],[199,429],[178,446],[158,465],[140,488],[124,512],[114,540],[107,570],[105,603],[105,603],[107,638],[115,671],[127,702],[144,731],[165,757],[191,781],[220,801],[255,818],[285,829],[317,838],[351,844],[387,848],[425,849],[425,849],[461,848],[495,844],[528,837],[559,828],[588,815],[614,800],[637,783],[657,762],[672,739],[684,713],[691,685],[693,654],[693,654],[692,624],[688,599],[682,577],[674,559],[663,545],[651,535],[635,529],[618,527],[618,527],[606,528],[594,531],[584,536],[575,543],[567,551],[561,561],[558,570],[557,581],[557,581],[557,590],[558,599],[559,608],[560,616],[560,616],[561,630],[562,641],[563,649],[563,654],[563,654],[560,674],[553,691],[540,706],[522,718],[500,728],[476,735],[449,739],[420,740],[420,740],[380,738],[344,732],[314,722],[289,709],[269,691],[254,671],[246,647],[243,620],[243,620],[244,602],[249,585],[256,569],[267,555],[279,542],[293,530],[308,520],[325,510],[344,501],[367,490],[393,479],[423,467],[423,467],[459,452],[492,438],[520,424],[545,411],[567,397],[588,382],[606,363],[624,343],[638,320],[648,295],[654,267],[656,237],[656,237],[652,192],[642,151],[624,115],[599,83],[567,56],[535,36],[500,20],[462,8],[420,-1],[375,-6],[327,-8],[327,-8]]],"advance":693},"T":{"paths":[[[841,830],[856,826],[868,822],[879,816],[888,809],[894,801],[899,793],[902,784],[903,774],[903,774],[902,759],[898,746],[893,735],[885,726],[874,720],[861,716],[845,714],[826,714],[826,714],[783,717],[746,720],[713,722],[686,724],[658,725],[627,726],[592,726],[553,727],[553,727],[545,686],[537,645],[529,604],[521,563],[514,522],[506,481],[499,440],[492,398],[485,357],[485,357],[479,322],[474,284],[468,243],[462,200],[457,157],[452,119],[449,85],[446,55],[446,55],[444,41],[439,29],[432,19],[422,11],[410,4],[398,-1],[384,-4],[369,-5],[369,-5],[353,-4],[340,-1],[328,4],[318,11],[310,20],[305,30],[301,41],[300,53],[300,53],[300,67],[302,85],[304,107],[308,133],[311,161],[316,189],[320,219],[325,249],[325,249],[330,279],[335,306],[339,332],[342,355],[342,355],[348,393],[354,431],[360,468],[367,506],[374,543],[381,579],[388,614],[395,648],[395,648],[397,656],[398,664],[400,673],[402,683],[404,693],[406,703],[409,714],[411,726],[411,726],[365,724],[324,721],[288,716],[257,710],[231,703],[209,694],[191,685],[178,674],[167,661],[160,647],[155,631],[154,613],[154,613],[155,596],[159,580],[165,564],[174,548],[174,548],[176,544],[177,541],[178,537],[178,533],[178,533],[177,524],[172,515],[165,506],[156,498],[144,490],[133,485],[121,482],[109,481],[109,481],[101,482],[94,484],[87,487],[81,491],[81,491],[71,500],[63,512],[55,525],[48,540],[42,556],[38,573],[36,592],[35,611],[35,611],[38,651],[49,688],[66,720],[91,748],[115,767],[144,784],[178,799],[216,812],[260,823],[293,829],[330,835],[369,839],[410,843],[455,845],[501,847],[551,847],[551,847],[593,847],[632,846],[667,846],[699,844],[727,843],[758,841],[788,838],[815,834],[841,830],[841,830]]],"advance":697},"U":{"paths":[[[332,-5],[293,-2],[258,7],[229,21],[205,42],[186,67],[173,96],[165,129],[162,166],[162,166],[163,189],[165,215],[169,243],[175,273],[175,273],[237,559],[238,565],[240,574],[243,587],[247,603],[250,621],[252,641],[254,660],[254,681],[254,681],[253,692],[252,702],[249,710],[245,717],[239,722],[233,726],[227,728],[219,729],[219,729],[203,727],[187,722],[168,713],[149,701],[129,684],[108,664],[87,641],[65,613],[65,613],[58,605],[50,599],[42,595],[34,594],[34,594],[27,595],[21,597],[15,602],[10,608],[5,614],[2,622],[0,630],[-1,638],[-1,638],[1,654],[6,671],[15,689],[27,708],[27,708],[57,745],[88,777],[121,802],[155,822],[191,837],[228,845],[266,848],[266,848],[295,846],[320,839],[343,827],[362,811],[377,790],[387,765],[394,736],[396,702],[396,702],[396,677],[394,653],[392,630],[389,608],[385,585],[380,557],[373,526],[365,491],[365,491],[324,308],[323,303],[321,296],[319,287],[317,276],[315,265],[313,254],[311,243],[309,233],[308,222],[307,212],[306,202],[306,192],[306,192],[307,177],[311,163],[316,151],[324,141],[334,133],[346,127],[359,123],[375,122],[375,122],[405,126],[435,138],[466,158],[497,186],[517,210],[537,237],[556,270],[575,306],[593,347],[611,393],[622,425],[633,460],[643,496],[653,535],[662,575],[670,618],[678,662],[685,709],[692,757],[692,757],[696,781],[701,800],[706,816],[713,828],[721,837],[732,843],[747,847],[765,848],[765,848],[781,847],[796,843],[807,836],[817,827],[824,815],[830,800],[833,781],[834,759],[834,759],[834,744],[832,728],[830,709],[828,688],[824,664],[819,635],[814,602],[808,565],[808,565],[801,522],[793,480],[787,438],[781,398],[775,359],[770,321],[765,284],[765,284],[762,257],[759,234],[758,214],[757,198],[757,198],[758,179],[762,162],[767,147],[776,136],[786,126],[797,119],[810,115],[825,114],[825,114],[841,115],[858,120],[874,126],[890,136],[906,149],[924,165],[943,185],[964,209],[964,209],[970,215],[977,220],[984,222],[991,223],[991,223],[997,222],[1003,220],[1007,216],[1012,211],[1015,204],[1017,197],[1019,188],[1019,178],[1019,178],[1018,160],[1014,143],[1008,129],[1000,116],[1000,116],[974,87],[948,62],[923,41],[897,24],[871,11],[845,2],[818,-3],[790,-5],[790,-5],[751,-2],[717,6],[687,19],[663,38],[644,60],[630,86],[622,116],[619,148],[619,148],[620,172],[623,204],[628,246],[635,296],[635,296],[620,255],[604,218],[587,183],[569,151],[550,122],[530,95],[509,72],[477,44],[444,23],[408,7],[371,-2],[332,-5],[332,-5]]],"advance":890},"V":{"paths":[[[864,432],[875,431],[884,430],[891,426],[898,422],[902,417],[905,411],[907,404],[908,396],[908,396],[907,383],[904,372],[899,360],[893,350],[884,341],[873,335],[859,331],[844,329],[844,329],[805,329],[769,331],[734,335],[702,341],[702,341],[684,305],[665,270],[645,236],[624,205],[602,174],[579,146],[555,119],[531,94],[497,63],[463,39],[430,20],[396,6],[363,-2],[329,-5],[329,-5],[290,0],[254,14],[223,39],[197,72],[174,116],[162,148],[152,182],[143,219],[136,258],[130,300],[126,345],[124,393],[123,443],[123,443],[123,486],[125,529],[127,570],[129,610],[133,649],[137,687],[142,723],[148,759],[148,759],[153,783],[159,803],[166,818],[174,830],[183,838],[196,843],[211,847],[230,848],[230,848],[259,844],[280,834],[292,816],[296,791],[296,791],[296,787],[296,783],[295,776],[294,769],[294,769],[287,725],[281,681],[276,639],[272,598],[268,557],[266,518],[264,480],[264,443],[264,443],[265,394],[267,349],[270,308],[275,272],[282,239],[290,211],[304,176],[321,151],[342,136],[366,131],[366,131],[393,136],[420,149],[449,172],[479,203],[499,228],[519,255],[538,284],[556,315],[574,349],[591,384],[591,384],[562,404],[538,428],[516,454],[499,483],[485,514],[476,548],[470,584],[468,622],[468,622],[470,660],[474,695],[482,727],[493,756],[506,781],[522,803],[539,822],[560,837],[581,849],[604,857],[629,862],[654,864],[654,864],[684,861],[711,853],[735,838],[756,818],[772,793],[784,764],[791,730],[793,692],[793,692],[792,659],[789,625],[784,590],[777,554],[767,517],[756,479],[743,441],[743,441],[770,437],[800,434],[831,433],[864,432],[864,432]],[[569,629],[573,583],[585,544],[604,511],[632,484],[632,484],[646,527],[657,567],[665,604],[669,638],[671,669],[671,669],[670,689],[668,705],[665,719],[660,731],[654,739],[647,745],[639,749],[630,750],[630,750],[617,748],[606,742],[595,732],[586,719],[579,701],[573,680],[570,656],[569,629],[569,629]]],"advance":763},"W":{"paths":[[[1318,432],[1329,431],[1338,430],[1345,426],[1352,422],[1356,417],[1359,411],[1361,404],[1362,396],[1362,396],[1361,383],[1358,372],[1353,360],[1347,350],[1338,341],[1327,335],[1313,331],[1298,329],[1298,329],[1260,329],[1223,332],[1189,335],[1156,341],[1156,341],[1138,305],[1119,270],[1099,236],[1079,205],[1057,174],[1035,146],[1012,119],[988,94],[955,63],[922,39],[890,20],[857,6],[825,-2],[793,-5],[793,-5],[752,1],[716,18],[686,48],[661,89],[649,117],[639,147],[630,180],[623,216],[618,254],[613,295],[611,339],[611,339],[594,291],[575,247],[557,206],[537,169],[517,136],[497,106],[476,80],[445,49],[414,26],[381,9],[349,-2],[315,-5],[315,-5],[278,0],[246,14],[217,38],[191,71],[170,115],[159,146],[149,179],[140,216],[133,255],[128,296],[124,340],[122,387],[121,436],[121,436],[121,473],[123,511],[125,550],[128,590],[131,631],[136,673],[141,715],[147,759],[147,759],[151,782],[157,801],[164,817],[173,829],[183,837],[196,843],[212,847],[231,848],[231,848],[245,847],[258,845],[268,841],[278,835],[285,827],[290,817],[293,803],[294,787],[294,787],[294,783],[294,777],[293,769],[292,760],[292,760],[286,715],[280,672],[275,630],[271,590],[268,551],[265,514],[263,478],[262,444],[262,411],[262,411],[263,360],[266,314],[270,272],[277,236],[285,204],[298,172],[312,149],[329,136],[347,131],[347,131],[365,136],[386,149],[408,172],[432,205],[448,231],[464,261],[481,296],[497,334],[514,376],[530,423],[541,455],[551,489],[561,525],[571,562],[580,600],[589,640],[597,681],[605,723],[613,767],[613,767],[618,788],[624,806],[633,820],[643,831],[654,838],[668,844],[683,847],[701,848],[701,848],[715,847],[728,845],[738,840],[747,835],[753,827],[757,818],[760,807],[761,794],[761,794],[761,786],[761,780],[760,774],[759,769],[759,769],[752,728],[747,688],[742,647],[738,606],[735,565],[733,525],[731,484],[731,443],[731,443],[731,400],[732,361],[734,326],[736,294],[739,266],[743,235],[750,208],[758,185],[768,166],[779,150],[794,140],[811,133],[830,131],[830,131],[855,136],[881,149],[908,172],[937,204],[956,229],[975,256],[994,285],[1011,316],[1028,349],[1045,384],[1045,384],[1016,404],[992,428],[970,454],[953,483],[939,514],[930,548],[924,584],[922,622],[922,622],[924,660],[928,695],[936,727],[947,756],[960,781],[976,803],[993,822],[1014,837],[1035,849],[1058,857],[1083,862],[1108,864],[1108,864],[1138,861],[1165,853],[1189,838],[1210,818],[1226,793],[1238,764],[1245,730],[1247,692],[1247,692],[1246,659],[1243,625],[1238,591],[1231,555],[1222,518],[1211,480],[1198,441],[1198,441],[1225,437],[1254,434],[1285,433],[1318,432],[1318,432]],[[1023,629],[1027,583],[1039,544],[1058,511],[1086,484],[1086,484],[1100,527],[1111,567],[1119,604],[1123,638],[1125,669],[1125,669],[1124,689],[1122,705],[1119,719],[1114,731],[1108,739],[1101,745],[1093,749],[1084,750],[1084,750],[1071,748],[1060,742],[1049,732],[1040,719],[1033,701],[1027,680],[1024,656],[1023,629],[1023,629]]],"advance":1217},"X":{"paths":[[[813,223],[819,222],[825,220],[829,216],[834,211],[837,204],[839,197],[841,188],[841,178],[841,178],[840,160],[836,143],[830,129],[822,116],[822,116],[798,89],[773,65],[749,44],[725,27],[700,13],[674,3],[647,-3],[618,-5],[618,-5],[576,-2],[540,8],[509,25],[484,48],[466,71],[450,98],[435,129],[422,164],[410,203],[410,203],[376,327],[140,35],[130,24],[120,14],[109,7],[99,3],[88,-1],[76,-3],[64,-5],[50,-5],[50,-5],[37,-4],[24,-2],[13,1],[4,6],[-5,11],[-10,18],[-14,26],[-15,35],[-15,35],[-13,48],[-8,62],[1,76],[14,92],[14,92],[338,461],[306,578],[294,616],[282,648],[269,673],[255,693],[241,707],[225,718],[209,724],[191,726],[191,726],[163,721],[134,707],[101,683],[67,649],[67,649],[61,643],[54,639],[47,637],[40,636],[40,636],[33,637],[26,639],[20,642],[15,648],[10,654],[7,661],[5,668],[4,677],[4,677],[6,692],[11,708],[20,725],[33,742],[33,742],[54,765],[76,785],[98,803],[122,819],[147,832],[175,841],[204,846],[236,848],[236,848],[270,845],[301,837],[328,823],[353,804],[375,778],[394,745],[411,706],[426,660],[426,660],[446,590],[621,803],[631,814],[641,824],[652,831],[662,837],[673,841],[685,845],[699,846],[713,847],[713,847],[726,846],[737,845],[747,841],[756,837],[762,832],[767,825],[770,818],[771,809],[771,809],[769,797],[764,783],[756,769],[744,754],[744,754],[484,454],[541,250],[548,225],[555,203],[562,185],[568,169],[574,156],[581,145],[589,135],[598,128],[607,122],[618,117],[630,115],[644,114],[644,114],[660,115],[676,120],[692,126],[709,136],[726,149],[745,165],[765,185],[786,209],[786,209],[792,215],[799,220],[806,222],[813,223],[813,223]]],"advance":712},"Y":{"paths":[[[908,224],[911,225],[916,226],[920,226],[926,226],[926,226],[941,223],[952,215],[958,201],[960,182],[960,182],[959,170],[957,160],[954,150],[950,142],[944,134],[936,128],[927,124],[917,121],[917,121],[881,114],[845,107],[809,99],[773,91],[738,83],[738,83],[735,59],[727,11],[718,-33],[706,-74],[693,-112],[678,-147],[662,-179],[644,-207],[624,-232],[595,-261],[563,-285],[530,-303],[494,-316],[456,-324],[415,-327],[415,-327],[376,-324],[341,-317],[312,-304],[287,-286],[267,-265],[252,-240],[244,-213],[241,-183],[241,-183],[245,-142],[256,-103],[275,-65],[301,-30],[335,4],[360,24],[388,44],[419,63],[453,81],[490,99],[531,116],[574,133],[620,149],[620,149],[640,290],[642,303],[645,318],[647,335],[650,354],[650,354],[634,314],[616,278],[597,246],[576,217],[554,191],[530,169],[500,147],[469,130],[436,118],[402,110],[367,108],[367,108],[327,111],[291,121],[261,138],[236,161],[216,189],[202,221],[194,256],[191,296],[191,296],[192,315],[193,335],[196,356],[199,378],[204,402],[209,430],[216,462],[224,498],[224,498],[231,531],[237,560],[242,586],[247,608],[250,628],[252,647],[254,664],[254,681],[254,681],[252,702],[245,717],[233,726],[217,729],[217,729],[202,727],[185,722],[168,713],[149,701],[128,684],[108,664],[87,641],[65,613],[65,613],[58,605],[50,599],[42,595],[34,594],[34,594],[27,595],[21,597],[15,602],[10,608],[5,614],[2,622],[0,630],[-1,638],[-1,638],[1,654],[6,671],[15,689],[27,708],[27,708],[57,745],[88,777],[121,802],[155,822],[191,837],[228,845],[266,848],[266,848],[295,846],[320,839],[343,827],[362,811],[377,790],[387,765],[394,736],[396,702],[396,702],[395,676],[394,649],[391,623],[387,596],[381,566],[375,534],[367,497],[358,457],[358,457],[352,433],[348,412],[343,393],[340,377],[337,362],[336,349],[334,337],[334,326],[334,326],[335,302],[339,282],[344,266],[352,253],[363,243],[377,237],[394,232],[415,231],[415,231],[442,235],[470,246],[497,264],[526,291],[548,317],[569,348],[589,384],[609,425],[628,471],[638,502],[649,535],[658,569],[667,606],[674,643],[681,683],[688,724],[693,767],[693,767],[696,787],[701,805],[708,819],[716,830],[726,838],[738,843],[752,847],[768,848],[768,848],[799,844],[821,831],[834,809],[838,778],[838,778],[838,772],[838,767],[837,763],[837,759],[837,759],[831,717],[825,676],[820,637],[814,598],[809,561],[803,525],[798,490],[798,490],[793,454],[788,417],[782,380],[777,342],[771,304],[765,266],[760,227],[754,188],[754,188],[791,198],[829,207],[868,216],[908,224],[908,224]],[[604,37],[605,44],[548,22],[499,0],[458,-24],[424,-49],[397,-75],[378,-102],[367,-131],[363,-160],[363,-160],[364,-173],[367,-186],[373,-197],[381,-206],[390,-215],[402,-220],[415,-224],[430,-225],[430,-225],[463,-221],[493,-209],[520,-188],[543,-159],[563,-123],[580,-78],[594,-24],[604,37],[604,37]]],"advance":851},"Z":{"paths":[[[822,223],[828,222],[834,220],[838,216],[843,211],[846,204],[848,197],[850,188],[850,178],[850,178],[849,160],[845,143],[839,129],[831,116],[831,116],[803,85],[776,59],[749,38],[723,22],[695,10],[665,2],[632,-3],[596,-5],[596,-5],[571,-4],[546,-2],[523,2],[500,8],[477,15],[451,24],[423,35],[393,47],[393,47],[367,58],[342,68],[319,76],[297,84],[297,84],[275,61],[253,42],[233,26],[214,15],[195,6],[176,0],[156,-4],[136,-5],[136,-5],[110,-3],[87,1],[66,9],[48,21],[34,34],[23,50],[17,67],[15,87],[15,87],[16,102],[20,117],[27,131],[36,144],[47,156],[60,167],[76,177],[93,185],[112,192],[133,196],[155,199],[179,200],[179,200],[192,200],[204,200],[213,199],[221,199],[221,199],[247,232],[273,265],[298,298],[323,331],[347,365],[372,399],[396,433],[419,467],[443,502],[465,536],[488,571],[510,607],[532,642],[554,678],[575,714],[575,714],[540,719],[506,724],[471,727],[435,728],[400,729],[400,729],[356,728],[318,725],[284,719],[255,712],[232,703],[208,687],[191,668],[181,646],[178,619],[178,619],[178,611],[179,603],[180,596],[182,590],[184,584],[187,577],[190,570],[194,562],[194,562],[198,554],[201,547],[202,541],[203,536],[203,536],[202,526],[198,518],[193,510],[185,503],[175,497],[165,492],[154,490],[142,489],[142,489],[130,490],[119,493],[110,497],[101,504],[101,504],[92,513],[84,524],[77,537],[71,551],[65,566],[62,582],[60,599],[59,617],[59,617],[63,661],[75,701],[94,735],[121,765],[156,790],[185,805],[216,817],[251,828],[287,836],[326,841],[368,845],[412,846],[412,846],[452,845],[492,844],[532,841],[574,837],[614,832],[653,825],[691,817],[728,808],[728,808],[742,804],[753,798],[762,792],[768,786],[772,778],[776,769],[777,759],[778,748],[778,748],[777,735],[775,724],[770,714],[764,706],[756,699],[747,695],[737,692],[725,691],[725,691],[718,691],[696,656],[675,621],[653,587],[631,552],[609,519],[587,485],[565,451],[543,418],[521,386],[499,353],[499,353],[471,312],[446,276],[423,245],[404,218],[387,196],[374,178],[374,178],[402,172],[428,166],[453,160],[475,154],[475,154],[500,147],[523,142],[543,137],[561,134],[576,131],[591,129],[604,127],[617,127],[617,127],[645,128],[671,132],[695,138],[717,147],[737,158],[757,172],[776,189],[795,209],[795,209],[801,215],[808,220],[815,222],[822,223],[822,223]]],"advance":721},"Ç":{"paths":[[[755,182],[762,185],[769,187],[775,188],[780,188],[780,188],[788,187],[794,185],[800,181],[804,176],[808,170],[810,162],[812,154],[812,145],[812,145],[808,117],[796,92],[775,72],[746,55],[746,55],[709,40],[670,27],[631,17],[591,8],[550,2],[509,-3],[466,-5],[466,-5],[479,-22],[489,-41],[494,-63],[496,-86],[496,-86],[493,-122],[483,-154],[467,-182],[445,-207],[416,-228],[384,-242],[347,-251],[305,-254],[305,-254],[287,-254],[271,-253],[256,-251],[243,-249],[243,-249],[234,-247],[226,-243],[219,-239],[214,-234],[209,-228],[206,-220],[205,-212],[204,-202],[204,-202],[205,-191],[207,-181],[210,-173],[214,-167],[220,-162],[227,-159],[235,-157],[244,-156],[244,-156],[248,-156],[251,-156],[254,-157],[257,-157],[257,-157],[270,-159],[284,-160],[297,-161],[310,-161],[310,-161],[329,-160],[346,-157],[360,-152],[373,-144],[382,-135],[389,-124],[394,-110],[395,-94],[395,-94],[394,-82],[390,-72],[383,-62],[374,-54],[362,-48],[348,-44],[333,-41],[315,-40],[315,-40],[303,-40],[292,-38],[283,-36],[275,-33],[269,-29],[265,-23],[262,-17],[261,-9],[261,-9],[262,1],[264,11],[268,19],[274,26],[274,26],[236,43],[201,64],[170,89],[143,117],[119,149],[99,184],[84,221],[73,261],[66,303],[64,348],[64,348],[65,389],[69,429],[74,468],[82,505],[92,541],[105,576],[120,609],[139,646],[161,679],[185,710],[211,738],[239,763],[270,786],[302,805],[336,820],[370,832],[406,841],[443,846],[481,848],[481,848],[522,846],[559,839],[592,828],[621,812],[645,793],[670,763],[687,728],[698,689],[701,646],[701,646],[700,617],[696,591],[689,568],[680,548],[668,532],[653,520],[637,513],[618,511],[618,511],[605,512],[593,514],[583,518],[574,524],[567,531],[562,540],[559,550],[558,562],[558,562],[558,567],[559,575],[560,584],[562,595],[562,595],[565,609],[567,622],[568,633],[568,643],[568,643],[562,683],[544,711],[513,728],[471,734],[471,734],[438,731],[407,723],[375,710],[345,691],[316,667],[291,638],[268,604],[248,565],[235,530],[224,493],[217,453],[212,411],[211,366],[211,366],[214,320],[222,279],[235,242],[254,209],[278,181],[307,157],[342,139],[381,125],[426,118],[476,115],[476,115],[509,116],[541,119],[574,124],[608,132],[642,141],[678,152],[715,166],[755,182],[755,182]]],"advance":686},"Ğ":{"paths":[[[892,221],[898,220],[904,218],[908,214],[913,209],[916,202],[918,194],[920,186],[920,177],[920,177],[920,166],[918,157],[916,148],[913,141],[909,135],[904,129],[898,123],[891,118],[891,118],[869,104],[844,86],[815,67],[781,44],[744,18],[703,-10],[703,-10],[694,-55],[685,-98],[674,-138],[664,-177],[653,-213],[641,-247],[628,-279],[615,-308],[602,-336],[576,-379],[547,-412],[516,-436],[482,-450],[445,-455],[445,-455],[421,-453],[399,-447],[379,-437],[362,-423],[348,-407],[338,-387],[332,-365],[330,-341],[330,-341],[331,-317],[335,-294],[342,-270],[351,-246],[364,-221],[381,-194],[403,-166],[430,-135],[450,-114],[473,-91],[499,-67],[527,-43],[558,-17],[592,9],[592,9],[595,28],[556,14],[517,3],[478,-3],[440,-5],[440,-5],[396,-3],[355,2],[315,11],[278,23],[243,39],[211,57],[181,79],[155,104],[131,131],[111,162],[94,195],[81,230],[72,267],[66,307],[64,348],[64,348],[65,390],[69,430],[74,469],[82,506],[93,542],[105,576],[120,610],[140,646],[162,680],[187,710],[214,738],[243,763],[275,786],[308,805],[343,820],[379,832],[416,841],[455,846],[495,848],[495,848],[539,846],[579,839],[614,828],[645,813],[671,794],[696,764],[714,730],[725,692],[729,649],[729,649],[728,621],[724,596],[717,574],[708,555],[696,539],[681,528],[665,521],[646,519],[646,519],[633,520],[622,522],[611,526],[603,532],[595,539],[590,548],[587,557],[586,568],[586,568],[586,574],[587,582],[588,591],[590,602],[590,602],[593,615],[595,627],[596,637],[596,646],[596,646],[594,666],[590,683],[582,698],[571,711],[556,721],[536,728],[513,733],[485,734],[485,734],[449,731],[415,724],[381,710],[350,692],[320,668],[293,640],[270,606],[249,567],[235,532],[225,494],[217,454],[213,411],[211,366],[211,366],[214,320],[221,279],[235,242],[253,209],[277,181],[305,157],[338,139],[376,125],[419,118],[466,115],[466,115],[501,117],[537,123],[573,132],[610,146],[610,146],[624,268],[522,268],[509,269],[497,271],[487,276],[479,282],[472,289],[468,299],[465,312],[464,326],[464,326],[465,339],[468,351],[472,361],[479,370],[487,377],[497,382],[507,385],[519,386],[519,386],[706,386],[717,385],[726,382],[735,378],[743,372],[749,363],[753,354],[754,343],[754,330],[754,330],[752,309],[748,278],[742,236],[734,185],[734,185],[723,109],[754,132],[785,154],[814,175],[842,195],[869,213],[869,213],[875,217],[881,219],[887,221],[892,221],[892,221]],[[456,-358],[469,-354],[483,-343],[498,-325],[513,-299],[525,-273],[537,-240],[549,-202],[560,-159],[571,-109],[571,-109],[536,-141],[506,-171],[481,-199],[462,-226],[447,-252],[436,-276],[430,-298],[428,-319],[428,-319],[430,-336],[435,-348],[444,-356],[456,-358],[456,-358]],[[509,912],[479,913],[451,917],[425,924],[402,933],[380,944],[362,956],[346,970],[333,986],[322,1002],[315,1018],[310,1035],[309,1052],[309,1052],[310,1062],[313,1071],[319,1078],[326,1085],[335,1090],[345,1094],[356,1096],[368,1097],[368,1097],[377,1097],[386,1095],[393,1093],[400,1090],[405,1085],[410,1079],[415,1072],[419,1064],[419,1064],[427,1049],[436,1037],[445,1027],[456,1020],[468,1015],[482,1011],[499,1009],[517,1008],[517,1008],[536,1009],[552,1012],[567,1016],[580,1023],[592,1031],[603,1041],[614,1053],[624,1067],[624,1067],[635,1080],[648,1090],[664,1095],[681,1097],[681,1097],[690,1096],[698,1095],[706,1091],[712,1087],[717,1082],[721,1075],[723,1068],[724,1059],[724,1059],[722,1043],[718,1026],[709,1010],[698,993],[684,976],[666,961],[646,947],[623,935],[598,925],[570,918],[541,913],[509,912],[509,912]]],"advance":811},"İ":{"paths":[[[494,842],[507,841],[518,839],[529,835],[538,830],[546,823],[552,816],[555,808],[556,799],[556,799],[555,784],[551,770],[545,758],[536,748],[525,739],[512,733],[496,729],[479,728],[479,728],[452,728],[428,728],[408,727],[391,727],[391,727],[389,716],[386,694],[380,662],[373,619],[373,619],[365,571],[359,533],[354,505],[351,488],[351,488],[330,357],[323,309],[316,264],[310,222],[305,182],[300,145],[295,111],[295,111],[306,111],[320,112],[335,112],[352,112],[352,112],[376,111],[397,109],[412,104],[424,98],[432,90],[438,81],[442,69],[443,56],[443,56],[442,44],[438,32],[431,22],[423,12],[411,4],[398,-1],[382,-5],[365,-6],[365,-6],[351,-6],[333,-5],[311,-5],[286,-4],[286,-4],[263,-3],[245,-2],[230,-2],[220,-2],[220,-2],[188,-3],[154,-5],[119,-8],[82,-13],[82,-13],[67,-15],[54,-17],[43,-18],[35,-18],[35,-18],[24,-17],[15,-15],[6,-11],[-2,-6],[-9,1],[-13,9],[-16,18],[-17,29],[-17,29],[-15,46],[-9,61],[1,74],[15,85],[33,94],[54,100],[78,104],[105,106],[105,106],[152,107],[155,129],[163,180],[170,225],[176,266],[181,301],[186,330],[190,355],[190,355],[212,486],[219,525],[225,564],[231,604],[237,644],[243,684],[248,725],[248,725],[164,724],[147,725],[134,727],[123,730],[115,736],[109,742],[104,749],[102,758],[101,768],[101,768],[107,798],[126,820],[156,835],[199,841],[199,841],[223,842],[250,843],[279,843],[311,843],[311,843],[494,842]],[[349,912],[329,913],[312,917],[297,924],[285,933],[275,944],[269,957],[264,971],[263,988],[263,988],[265,1005],[270,1021],[279,1035],[292,1048],[307,1059],[323,1066],[341,1071],[361,1072],[361,1072],[379,1071],[395,1067],[410,1062],[423,1054],[433,1043],[440,1031],[445,1017],[446,1001],[446,1001],[444,982],[439,964],[431,949],[419,936],[405,926],[388,918],[370,914],[349,912],[349,912]]],"advance":495},"Ö":{"paths":[[[380,-5],[337,-2],[295,5],[256,18],[220,35],[186,57],[155,84],[129,116],[106,153],[91,185],[79,219],[71,256],[66,296],[64,338],[64,338],[65,381],[69,422],[74,462],[82,500],[92,537],[105,572],[120,606],[139,643],[161,677],[185,709],[211,737],[240,763],[271,785],[303,804],[336,820],[371,832],[407,841],[444,846],[482,848],[482,848],[525,846],[567,838],[606,826],[643,808],[676,786],[707,759],[733,727],[756,691],[771,658],[783,624],[791,587],[796,547],[798,505],[798,505],[797,462],[793,421],[788,381],[780,343],[770,306],[757,271],[743,237],[723,200],[701,166],[677,134],[651,106],[622,80],[592,58],[559,39],[526,23],[491,11],[455,2],[418,-3],[380,-5],[380,-5]],[[390,113],[428,116],[463,125],[497,140],[528,161],[556,187],[580,218],[601,254],[619,295],[631,330],[639,367],[646,405],[650,446],[651,488],[651,488],[649,533],[643,574],[633,610],[619,642],[601,669],[574,695],[544,715],[510,726],[472,730],[472,730],[435,727],[400,718],[367,703],[336,683],[308,656],[284,626],[262,590],[244,550],[232,514],[223,477],[216,438],[212,398],[211,355],[211,355],[213,310],[219,269],[229,233],[243,201],[261,175],[288,148],[318,128],[352,117],[390,113],[390,113]],[[391,907],[376,908],[362,912],[350,917],[340,926],[332,936],[326,949],[322,964],[321,981],[321,981],[322,1000],[327,1018],[333,1032],[343,1045],[355,1055],[369,1062],[384,1067],[402,1068],[402,1068],[417,1067],[431,1063],[443,1058],[453,1050],[461,1039],[467,1026],[471,1011],[472,994],[472,994],[471,975],[467,958],[460,943],[450,930],[438,920],[424,913],[409,908],[391,907],[391,907]],[[599,907],[584,908],[570,912],[558,917],[548,926],[540,936],[534,949],[530,964],[529,981],[529,981],[530,1000],[535,1018],[541,1032],[551,1045],[563,1055],[577,1062],[592,1067],[610,1068],[610,1068],[625,1067],[639,1063],[651,1058],[661,1050],[669,1039],[675,1026],[679,1011],[680,994],[680,994],[679,975],[675,958],[668,943],[658,930],[646,920],[632,913],[617,908],[599,907],[599,907]]],"advance":816},"Ş":{"paths":[[[618,527],[606,528],[594,531],[584,536],[575,543],[567,551],[561,561],[558,570],[557,581],[557,581],[557,590],[558,599],[559,608],[560,616],[560,616],[561,630],[562,641],[563,649],[563,654],[563,654],[560,674],[553,691],[540,706],[522,718],[500,728],[476,735],[449,739],[420,740],[420,740],[380,738],[344,732],[314,722],[289,709],[269,691],[254,671],[246,647],[243,620],[243,620],[244,602],[249,585],[256,569],[267,555],[279,542],[293,530],[308,520],[325,510],[344,501],[367,490],[393,479],[423,467],[423,467],[459,452],[492,438],[520,424],[545,411],[567,397],[588,382],[606,363],[624,343],[638,320],[648,295],[654,267],[656,237],[656,237],[653,199],[645,163],[632,131],[614,102],[590,76],[562,53],[529,33],[493,18],[453,6],[409,-3],[409,-3],[423,-19],[433,-39],[439,-61],[441,-86],[441,-86],[438,-122],[428,-154],[412,-182],[390,-207],[361,-228],[329,-242],[292,-251],[250,-254],[250,-254],[232,-254],[216,-253],[201,-251],[188,-249],[188,-249],[179,-247],[171,-243],[164,-239],[159,-234],[154,-228],[151,-220],[150,-212],[149,-202],[149,-202],[150,-191],[152,-181],[155,-173],[159,-167],[165,-162],[172,-159],[180,-157],[189,-156],[189,-156],[193,-156],[196,-156],[199,-157],[202,-157],[202,-157],[215,-159],[229,-160],[242,-161],[255,-161],[255,-161],[274,-160],[291,-157],[305,-152],[318,-144],[327,-135],[334,-124],[339,-110],[340,-94],[340,-94],[339,-82],[335,-72],[328,-62],[319,-54],[307,-48],[293,-44],[278,-41],[260,-40],[260,-40],[248,-40],[237,-38],[228,-36],[220,-33],[214,-29],[210,-23],[207,-17],[206,-9],[206,-9],[206,-6],[206,-4],[207,-2],[207,0],[207,0],[208,4],[169,15],[135,30],[105,49],[80,71],[60,97],[46,127],[37,160],[34,197],[34,197],[35,223],[39,246],[45,265],[53,281],[64,294],[77,303],[92,308],[109,310],[109,310],[122,309],[134,307],[144,302],[153,296],[160,289],[166,280],[169,271],[170,260],[170,260],[170,250],[169,241],[168,233],[167,225],[167,225],[167,223],[167,220],[166,216],[166,211],[165,206],[164,201],[164,195],[164,190],[164,190],[167,169],[175,151],[190,135],[210,123],[235,113],[264,107],[298,102],[337,101],[337,101],[377,103],[413,109],[444,118],[470,132],[491,148],[506,168],[515,191],[518,217],[518,217],[517,233],[513,249],[506,263],[496,276],[484,287],[471,298],[457,308],[441,317],[423,325],[401,335],[376,345],[348,357],[348,357],[311,372],[278,386],[249,400],[223,414],[199,429],[178,446],[158,465],[140,488],[124,512],[114,540],[107,570],[105,603],[105,603],[107,638],[115,671],[127,702],[144,731],[165,757],[191,781],[220,801],[255,818],[285,829],[317,838],[351,844],[387,848],[425,849],[425,849],[461,848],[495,844],[528,837],[559,828],[588,815],[614,800],[637,783],[657,762],[672,739],[684,713],[691,685],[693,654],[693,654],[692,624],[688,599],[682,577],[674,559],[663,545],[651,535],[635,529],[618,527],[618,527]]],"advance":693},"Ü":{"paths":[[[332,-5],[293,-2],[258,7],[229,21],[205,42],[186,67],[173,96],[165,129],[162,166],[162,166],[163,189],[165,215],[169,243],[175,273],[175,273],[237,559],[238,565],[240,574],[243,587],[247,603],[250,621],[252,641],[254,660],[254,681],[254,681],[253,692],[252,702],[249,710],[245,717],[239,722],[233,726],[227,728],[219,729],[219,729],[203,727],[187,722],[168,713],[149,701],[129,684],[108,664],[87,641],[65,613],[65,613],[58,605],[50,599],[42,595],[34,594],[34,594],[27,595],[21,597],[15,602],[10,608],[5,614],[2,622],[0,630],[-1,638],[-1,638],[1,654],[6,671],[15,689],[27,708],[27,708],[57,745],[88,777],[121,802],[155,822],[191,837],[228,845],[266,848],[266,848],[295,846],[320,839],[343,827],[362,811],[377,790],[387,765],[394,736],[396,702],[396,702],[396,677],[394,653],[392,630],[389,608],[385,585],[380,557],[373,526],[365,491],[365,491],[324,308],[323,303],[321,296],[319,287],[317,276],[315,265],[313,254],[311,243],[309,233],[308,222],[307,212],[306,202],[306,192],[306,192],[307,177],[311,163],[316,151],[324,141],[334,133],[346,127],[359,123],[375,122],[375,122],[405,126],[435,138],[466,158],[497,186],[517,210],[537,237],[556,270],[575,306],[593,347],[611,393],[622,425],[633,460],[643,496],[653,535],[662,575],[670,618],[678,662],[685,709],[692,757],[692,757],[696,781],[701,800],[706,816],[713,828],[721,837],[732,843],[747,847],[765,848],[765,848],[781,847],[796,843],[807,836],[817,827],[824,815],[830,800],[833,781],[834,759],[834,759],[834,744],[832,728],[830,709],[828,688],[824,664],[819,635],[814,602],[808,565],[808,565],[801,522],[793,480],[787,438],[781,398],[775,359],[770,321],[765,284],[765,284],[762,257],[759,234],[758,214],[757,198],[757,198],[758,179],[762,162],[767,147],[776,136],[786,126],[797,119],[810,115],[825,114],[825,114],[841,115],[858,120],[874,126],[890,136],[906,149],[924,165],[943,185],[964,209],[964,209],[970,215],[977,220],[984,222],[991,223],[991,223],[997,222],[1003,220],[1007,216],[1012,211],[1015,204],[1017,197],[1019,188],[1019,178],[1019,178],[1018,160],[1014,143],[1008,129],[1000,116],[1000,116],[974,87],[948,62],[923,41],[897,24],[871,11],[845,2],[818,-3],[790,-5],[790,-5],[751,-2],[717,6],[687,19],[663,38],[644,60],[630,86],[622,116],[619,148],[619,148],[620,172],[623,204],[628,246],[635,296],[635,296],[620,255],[604,218],[587,183],[569,151],[550,122],[530,95],[509,72],[477,44],[444,23],[408,7],[371,-2],[332,-5],[332,-5]],[[442,912],[427,913],[413,917],[401,922],[391,931],[383,941],[377,954],[373,969],[372,986],[372,986],[373,1005],[378,1023],[384,1037],[394,1050],[406,1060],[420,1067],[435,1072],[453,1073],[453,1073],[468,1072],[482,1068],[494,1063],[504,1055],[512,1044],[518,1031],[522,1016],[523,999],[523,999],[522,980],[518,963],[511,948],[501,935],[489,925],[475,918],[460,913],[442,912],[442,912]],[[650,912],[635,913],[621,917],[609,922],[599,931],[591,941],[585,954],[581,969],[580,986],[580,986],[581,1005],[586,1023],[592,1037],[602,1050],[614,1060],[628,1067],[643,1072],[661,1073],[661,1073],[676,1072],[690,1068],[702,1063],[712,1055],[720,1044],[726,1031],[730,1016],[731,999],[731,999],[730,980],[726,963],[719,948],[709,935],[697,925],[683,918],[668,913],[650,912],[650,912]]],"advance":890},"Â":{"paths":[[[300,-5],[266,-3],[234,4],[204,14],[176,29],[149,48],[126,71],[105,97],[88,128],[74,161],[64,198],[58,237],[56,280],[56,280],[57,323],[61,365],[68,406],[77,446],[89,486],[104,524],[121,562],[141,597],[163,631],[188,663],[216,693],[245,720],[278,746],[313,770],[346,788],[380,804],[415,817],[453,828],[492,837],[532,843],[574,847],[618,848],[618,848],[641,848],[666,846],[691,844],[717,841],[742,837],[767,832],[790,827],[812,820],[812,820],[824,815],[833,806],[838,795],[840,780],[840,780],[839,767],[835,755],[829,743],[821,731],[810,721],[799,714],[788,709],[775,708],[775,708],[771,708],[768,708],[765,709],[763,709],[763,709],[738,715],[715,719],[693,723],[674,727],[655,729],[636,731],[616,732],[596,732],[596,732],[555,730],[516,725],[479,717],[444,705],[411,689],[380,671],[346,644],[316,615],[289,582],[266,547],[247,508],[234,474],[223,439],[214,403],[208,366],[204,329],[203,290],[203,290],[205,250],[211,215],[222,184],[237,159],[255,138],[275,124],[298,115],[324,112],[324,112],[354,115],[381,125],[407,140],[431,162],[449,184],[467,212],[483,244],[499,282],[515,324],[524,353],[534,385],[543,419],[553,456],[562,495],[571,537],[581,581],[590,628],[590,628],[594,641],[599,652],[606,660],[614,666],[624,670],[635,674],[648,675],[662,676],[662,676],[693,673],[715,665],[729,650],[733,630],[733,630],[733,626],[732,621],[731,616],[730,610],[730,610],[721,577],[713,543],[705,508],[697,472],[690,434],[683,396],[675,351],[669,311],[664,275],[662,244],[661,217],[661,217],[662,192],[665,170],[670,153],[677,139],[686,128],[697,120],[711,116],[726,114],[726,114],[742,115],[757,119],[772,126],[787,136],[802,148],[820,165],[839,185],[860,209],[860,209],[866,215],[873,220],[880,222],[887,223],[887,223],[893,222],[899,220],[903,216],[908,211],[911,204],[913,197],[915,188],[915,178],[915,178],[914,160],[910,143],[904,129],[896,116],[896,116],[872,88],[848,64],[824,43],[800,26],[775,12],[748,3],[718,-3],[685,-5],[685,-5],[652,-2],[622,5],[595,18],[572,36],[553,58],[537,84],[526,115],[518,150],[518,150],[495,109],[470,74],[442,46],[411,23],[377,8],[340,-2],[300,-5],[300,-5]],[[665,948],[624,1093],[544,951],[538,942],[531,934],[524,927],[515,921],[506,917],[497,914],[487,912],[478,911],[478,911],[468,912],[459,914],[450,917],[442,923],[435,929],[431,936],[428,944],[427,953],[427,953],[428,962],[430,971],[434,980],[440,990],[440,990],[532,1127],[552,1152],[577,1169],[605,1180],[637,1183],[637,1183],[652,1182],[665,1179],[676,1174],[687,1167],[696,1158],[704,1146],[712,1131],[720,1114],[720,1114],[767,993],[770,986],[772,979],[773,972],[773,965],[773,965],[772,954],[769,943],[763,934],[756,927],[747,920],[738,916],[727,913],[716,912],[716,912],[708,913],[700,914],[692,917],[685,922],[678,927],[672,933],[668,940],[665,948],[665,948]]],"advance":786},"Î":{"paths":[[[494,842],[507,841],[518,839],[529,835],[538,830],[546,823],[552,816],[555,808],[556,799],[556,799],[555,784],[551,770],[545,758],[536,748],[525,739],[512,733],[496,729],[479,728],[479,728],[452,728],[428,728],[408,727],[391,727],[391,727],[389,716],[386,694],[380,662],[373,619],[373,619],[365,571],[359,533],[354,505],[351,488],[351,488],[330,357],[323,309],[316,264],[310,222],[305,182],[300,145],[295,111],[295,111],[306,111],[320,112],[335,112],[352,112],[352,112],[376,111],[397,109],[412,104],[424,98],[432,90],[438,81],[442,69],[443,56],[443,56],[442,44],[438,32],[431,22],[423,12],[411,4],[398,-1],[382,-5],[365,-6],[365,-6],[351,-6],[333,-5],[311,-5],[286,-4],[286,-4],[263,-3],[245,-2],[230,-2],[220,-2],[220,-2],[188,-3],[154,-5],[119,-8],[82,-13],[82,-13],[67,-15],[54,-17],[43,-18],[35,-18],[35,-18],[24,-17],[15,-15],[6,-11],[-2,-6],[-9,1],[-13,9],[-16,18],[-17,29],[-17,29],[-15,46],[-9,61],[1,74],[15,85],[33,94],[54,100],[78,104],[105,106],[105,106],[152,107],[155,129],[163,180],[170,225],[176,266],[181,301],[186,330],[190,355],[190,355],[212,486],[219,525],[225,564],[231,604],[237,644],[243,684],[248,725],[248,725],[164,724],[147,725],[134,727],[123,730],[115,736],[109,742],[104,749],[102,758],[101,768],[101,768],[107,798],[126,820],[156,835],[199,841],[199,841],[223,842],[250,843],[279,843],[311,843],[311,843],[494,842]],[[411,948],[370,1093],[290,951],[284,942],[277,934],[270,927],[261,921],[252,917],[243,914],[233,912],[224,911],[224,911],[214,912],[205,914],[196,917],[188,923],[181,929],[177,936],[174,944],[173,953],[173,953],[174,962],[176,971],[180,980],[186,990],[186,990],[278,1127],[298,1152],[323,1169],[351,1180],[383,1183],[383,1183],[398,1182],[411,1179],[422,1174],[433,1167],[442,1158],[450,1146],[458,1131],[466,1114],[466,1114],[513,993],[516,986],[518,979],[519,972],[519,965],[519,965],[518,954],[515,943],[509,934],[502,927],[493,920],[484,916],[473,913],[462,912],[462,912],[454,913],[446,914],[438,917],[431,922],[424,927],[418,933],[414,940],[411,948],[411,948]]],"advance":495},"Û":{"paths":[[[332,-5],[293,-2],[258,7],[229,21],[205,42],[186,67],[173,96],[165,129],[162,166],[162,166],[163,189],[165,215],[169,243],[175,273],[175,273],[237,559],[238,565],[240,574],[243,587],[247,603],[250,621],[252,641],[254,660],[254,681],[254,681],[253,692],[252,702],[249,710],[245,717],[239,722],[233,726],[227,728],[219,729],[219,729],[203,727],[187,722],[168,713],[149,701],[129,684],[108,664],[87,641],[65,613],[65,613],[58,605],[50,599],[42,595],[34,594],[34,594],[27,595],[21,597],[15,602],[10,608],[5,614],[2,622],[0,630],[-1,638],[-1,638],[1,654],[6,671],[15,689],[27,708],[27,708],[57,745],[88,777],[121,802],[155,822],[191,837],[228,845],[266,848],[266,848],[295,846],[320,839],[343,827],[362,811],[377,790],[387,765],[394,736],[396,702],[396,702],[396,677],[394,653],[392,630],[389,608],[385,585],[380,557],[373,526],[365,491],[365,491],[324,308],[323,303],[321,296],[319,287],[317,276],[315,265],[313,254],[311,243],[309,233],[308,222],[307,212],[306,202],[306,192],[306,192],[307,177],[311,163],[316,151],[324,141],[334,133],[346,127],[359,123],[375,122],[375,122],[405,126],[435,138],[466,158],[497,186],[517,210],[537,237],[556,270],[575,306],[593,347],[611,393],[622,425],[633,460],[643,496],[653,535],[662,575],[670,618],[678,662],[685,709],[692,757],[692,757],[696,781],[701,800],[706,816],[713,828],[721,837],[732,843],[747,847],[765,848],[765,848],[781,847],[796,843],[807,836],[817,827],[824,815],[830,800],[833,781],[834,759],[834,759],[834,744],[832,728],[830,709],[828,688],[824,664],[819,635],[814,602],[808,565],[808,565],[801,522],[793,480],[787,438],[781,398],[775,359],[770,321],[765,284],[765,284],[762,257],[759,234],[758,214],[757,198],[757,198],[758,179],[762,162],[767,147],[776,136],[786,126],[797,119],[810,115],[825,114],[825,114],[841,115],[858,120],[874,126],[890,136],[906,149],[924,165],[943,185],[964,209],[964,209],[970,215],[977,220],[984,222],[991,223],[991,223],[997,222],[1003,220],[1007,216],[1012,211],[1015,204],[1017,197],[1019,188],[1019,178],[1019,178],[1018,160],[1014,143],[1008,129],[1000,116],[1000,116],[974,87],[948,62],[923,41],[897,24],[871,11],[845,2],[818,-3],[790,-5],[790,-5],[751,-2],[717,6],[687,19],[663,38],[644,60],[630,86],[622,116],[619,148],[619,148],[620,172],[623,204],[628,246],[635,296],[635,296],[620,255],[604,218],[587,183],[569,151],[550,122],[530,95],[509,72],[477,44],[444,23],[408,7],[371,-2],[332,-5],[332,-5]],[[606,948],[565,1093],[485,951],[479,942],[472,934],[465,927],[456,921],[447,917],[438,914],[428,912],[419,911],[419,911],[409,912],[400,914],[391,917],[383,923],[376,929],[372,936],[369,944],[368,953],[368,953],[369,962],[371,971],[375,980],[381,990],[381,990],[473,1127],[493,1152],[518,1169],[546,1180],[578,1183],[578,1183],[593,1182],[606,1179],[617,1174],[628,1167],[637,1158],[645,1146],[653,1131],[661,1114],[661,1114],[708,993],[711,986],[713,979],[714,972],[714,965],[714,965],[713,954],[710,943],[704,934],[697,927],[688,920],[679,916],[668,913],[657,912],[657,912],[649,913],[641,914],[633,917],[626,922],[619,927],[613,933],[609,940],[606,948],[606,948]]],"advance":890},"a":{"paths":[[[171,-5],[142,-2],[115,6],[92,20],[72,40],[56,64],[44,92],[37,123],[35,158],[35,158],[37,197],[44,236],[56,273],[72,310],[92,344],[115,374],[141,401],[171,425],[202,444],[234,457],[267,465],[301,468],[301,468],[311,467],[319,466],[326,463],[331,460],[334,454],[337,448],[340,439],[343,429],[343,429],[354,431],[365,432],[376,433],[387,433],[387,433],[408,431],[424,424],[433,413],[436,398],[436,398],[435,384],[432,363],[428,334],[421,298],[421,298],[411,245],[404,201],[399,165],[398,138],[398,138],[398,131],[400,125],[402,119],[406,114],[410,110],[414,107],[419,106],[425,105],[425,105],[435,107],[446,111],[458,119],[471,130],[486,144],[503,162],[522,183],[544,209],[544,209],[550,215],[557,220],[564,222],[571,223],[571,223],[577,222],[583,220],[587,216],[592,211],[595,204],[597,197],[599,188],[599,178],[599,178],[598,159],[594,143],[588,128],[580,116],[580,116],[559,92],[538,69],[516,49],[493,30],[470,15],[448,4],[426,-3],[404,-5],[404,-5],[388,-4],[372,1],[358,8],[344,18],[331,30],[319,44],[310,61],[302,79],[302,79],[274,42],[243,16],[209,0],[171,-5],[171,-5]],[[207,96],[218,98],[229,103],[239,111],[249,122],[258,136],[266,152],[273,171],[278,191],[278,191],[315,375],[294,373],[275,367],[256,357],[238,344],[221,327],[206,308],[192,287],[181,263],[172,238],[165,212],[161,185],[160,157],[160,157],[161,143],[163,130],[167,120],[173,111],[179,104],[187,100],[197,97],[207,96],[207,96]]],"advance":470},"b":{"paths":[[[580,307],[586,306],[592,304],[596,300],[600,294],[603,287],[605,279],[607,271],[607,261],[607,261],[607,249],[605,239],[603,230],[600,223],[596,216],[591,211],[585,207],[578,204],[578,204],[547,195],[515,188],[481,183],[446,180],[446,180],[434,141],[417,105],[396,74],[371,46],[342,24],[312,8],[281,-2],[248,-5],[248,-5],[201,0],[161,14],[127,38],[101,72],[87,100],[75,131],[67,166],[60,205],[56,248],[55,295],[55,295],[56,332],[58,371],[61,410],[65,450],[71,491],[79,533],[87,576],[97,618],[108,658],[120,697],[133,734],[148,769],[164,802],[181,834],[206,872],[233,902],[263,923],[294,936],[327,940],[327,940],[349,938],[369,930],[386,918],[401,901],[413,879],[422,855],[427,828],[429,798],[429,798],[427,757],[421,716],[412,676],[398,635],[384,602],[367,569],[346,535],[322,500],[295,465],[295,465],[327,460],[356,449],[381,432],[404,410],[423,383],[438,353],[448,321],[454,285],[454,285],[479,287],[506,292],[535,297],[566,305],[566,305],[569,306],[573,307],[576,307],[580,307],[580,307]],[[304,841],[294,837],[283,826],[272,808],[261,782],[249,749],[238,711],[227,668],[217,620],[211,585],[205,550],[200,513],[195,476],[191,437],[187,397],[187,397],[208,437],[228,475],[246,511],[263,546],[279,579],[293,611],[307,647],[318,681],[326,714],[330,745],[332,775],[332,775],[332,790],[330,803],[328,815],[325,824],[320,831],[316,837],[310,840],[304,841],[304,841]],[[252,101],[267,103],[281,108],[295,116],[307,127],[318,141],[327,159],[334,179],[339,202],[339,202],[324,213],[312,226],[301,241],[292,257],[284,274],[279,292],[276,310],[275,329],[275,329],[275,337],[276,346],[277,356],[279,367],[279,367],[276,367],[256,364],[238,357],[222,344],[208,327],[195,305],[187,279],[182,250],[180,218],[180,218],[181,191],[185,168],[192,148],[202,131],[213,118],[225,109],[238,103],[252,101],[252,101]]],"advance":473},"c":{"paths":[[[239,-5],[193,-2],[152,9],[116,26],[87,51],[63,80],[46,115],[35,154],[32,197],[32,197],[34,236],[40,273],[50,307],[64,339],[81,368],[101,393],[123,415],[147,433],[173,447],[199,458],[226,464],[254,466],[254,466],[280,464],[303,458],[323,448],[340,434],[353,416],[362,396],[368,374],[370,350],[370,350],[369,330],[365,311],[360,294],[352,279],[342,266],[330,257],[317,252],[303,250],[303,250],[294,251],[286,252],[279,255],[273,259],[267,264],[264,270],[262,276],[261,284],[261,284],[261,288],[262,292],[262,296],[263,300],[264,304],[265,308],[265,311],[266,313],[266,313],[268,320],[270,328],[271,334],[271,341],[271,341],[271,347],[269,353],[267,357],[265,361],[261,364],[257,366],[252,368],[246,368],[246,368],[235,367],[224,363],[213,356],[203,348],[194,336],[185,323],[178,309],[171,292],[166,274],[162,255],[160,236],[159,215],[159,215],[165,164],[184,128],[216,106],[260,99],[260,99],[281,101],[303,106],[325,114],[349,127],[372,142],[396,161],[419,183],[442,209],[442,209],[448,215],[455,220],[462,222],[469,223],[469,223],[475,222],[481,220],[485,216],[490,211],[493,204],[495,197],[497,188],[497,178],[497,178],[496,160],[492,144],[486,129],[478,116],[478,116],[453,89],[426,65],[397,44],[366,27],[333,13],[301,3],[270,-3],[239,-5],[239,-5]]],"advance":368},"d":{"paths":[[[616,223],[622,222],[628,220],[632,216],[637,211],[640,204],[642,197],[644,188],[644,178],[644,178],[643,159],[639,143],[633,128],[625,116],[625,116],[604,92],[582,70],[559,49],[535,31],[511,15],[486,4],[462,-3],[438,-5],[438,-5],[402,1],[371,17],[344,45],[322,84],[322,84],[302,60],[283,40],[265,24],[249,13],[232,5],[214,0],[195,-4],[175,-5],[175,-5],[146,-2],[119,6],[96,21],[75,41],[57,65],[45,93],[37,124],[35,159],[35,159],[37,198],[44,236],[54,273],[69,308],[88,340],[109,370],[134,396],[163,420],[193,439],[226,454],[260,465],[296,471],[296,471],[301,513],[306,554],[313,594],[320,632],[328,669],[337,705],[346,739],[357,771],[369,803],[391,852],[417,891],[445,918],[476,935],[509,940],[509,940],[530,938],[548,930],[565,918],[581,901],[593,879],[602,852],[607,820],[609,783],[609,783],[608,750],[605,716],[599,680],[591,643],[581,604],[569,563],[554,521],[541,488],[528,454],[513,420],[498,386],[481,352],[464,317],[446,283],[427,248],[407,213],[407,213],[410,186],[413,163],[418,145],[425,130],[432,119],[440,111],[449,107],[459,105],[459,105],[473,107],[486,111],[500,119],[514,129],[529,143],[547,161],[567,183],[589,209],[589,209],[595,215],[602,220],[609,222],[616,223],[616,223]],[[498,842],[489,838],[479,825],[470,804],[460,775],[453,746],[446,714],[439,679],[433,640],[428,598],[423,561],[419,524],[416,487],[413,448],[410,409],[408,370],[408,370],[429,418],[448,464],[465,508],[480,550],[492,590],[502,628],[510,665],[516,699],[519,731],[520,762],[520,762],[520,780],[518,796],[516,809],[514,821],[510,830],[506,837],[502,841],[498,842],[498,842]],[[210,96],[220,97],[229,100],[239,105],[248,112],[258,121],[270,134],[282,150],[296,169],[296,169],[292,197],[289,226],[287,257],[286,290],[286,290],[286,304],[287,322],[287,343],[288,368],[288,368],[262,357],[238,341],[216,320],[197,295],[181,265],[169,235],[162,203],[160,169],[160,169],[163,137],[173,114],[188,101],[210,96],[210,96]]],"advance":515},"e":{"paths":[[[494,223],[500,222],[506,220],[510,216],[515,211],[518,204],[520,197],[522,188],[522,178],[522,178],[521,159],[517,143],[511,128],[503,116],[503,116],[483,94],[458,73],[430,52],[399,33],[364,16],[329,5],[292,-3],[254,-5],[254,-5],[214,-3],[178,4],[145,16],[116,31],[91,52],[66,83],[48,120],[37,161],[33,208],[33,208],[35,242],[40,275],[49,306],[62,337],[78,365],[97,390],[118,412],[143,431],[169,446],[197,457],[227,464],[259,466],[259,466],[287,464],[311,457],[333,447],[352,432],[367,413],[378,391],[385,366],[387,338],[387,338],[384,305],[375,274],[359,245],[338,220],[315,201],[287,183],[253,167],[214,153],[170,141],[170,141],[185,121],[206,107],[233,98],[265,95],[265,95],[288,97],[313,103],[340,113],[368,127],[395,143],[421,163],[445,185],[467,209],[467,209],[473,215],[480,220],[487,222],[494,223],[494,223]],[[242,368],[224,365],[208,357],[193,344],[180,325],[168,302],[160,278],[156,250],[154,221],[154,221],[154,219],[182,227],[207,237],[228,248],[247,261],[262,276],[273,291],[279,308],[281,326],[281,326],[280,335],[278,343],[275,350],[271,357],[265,362],[258,365],[251,367],[242,368],[242,368]]],"advance":393},"f":{"paths":[[[447,280],[459,277],[468,270],[473,256],[475,238],[475,238],[467,203],[444,179],[405,164],[351,159],[351,159],[338,160],[322,161],[303,164],[282,168],[282,168],[288,136],[294,103],[299,67],[304,31],[307,-6],[310,-38],[311,-68],[312,-94],[312,-94],[311,-135],[306,-172],[299,-205],[290,-234],[277,-259],[258,-284],[237,-302],[212,-312],[185,-316],[185,-316],[152,-310],[123,-290],[100,-259],[83,-214],[75,-187],[69,-156],[64,-123],[60,-86],[56,-46],[54,-2],[52,44],[52,94],[52,94],[52,132],[54,171],[56,210],[59,248],[62,287],[67,326],[72,365],[79,405],[86,444],[94,484],[103,527],[113,568],[125,608],[137,646],[149,682],[163,717],[177,750],[192,781],[208,811],[237,857],[268,893],[300,919],[333,935],[367,940],[367,940],[389,937],[409,930],[426,916],[441,898],[452,875],[460,849],[465,819],[467,785],[467,785],[466,751],[461,717],[454,682],[444,647],[431,612],[415,576],[397,540],[375,503],[351,466],[324,428],[294,390],[261,351],[225,312],[186,273],[186,273],[182,235],[180,198],[178,164],[176,132],[176,101],[176,101],[176,67],[177,32],[178,-3],[179,-39],[181,-74],[183,-110],[187,-158],[192,-192],[199,-212],[206,-219],[206,-219],[219,-212],[229,-193],[234,-160],[236,-115],[236,-115],[235,-76],[233,-38],[230,-1],[226,36],[220,73],[213,111],[206,150],[197,190],[197,190],[197,197],[199,205],[201,213],[206,223],[211,233],[216,242],[222,250],[229,258],[236,265],[242,269],[248,272],[254,273],[254,273],[265,273],[276,273],[289,272],[302,271],[302,271],[307,271],[312,270],[317,270],[323,270],[323,270],[344,270],[365,272],[388,274],[412,277],[412,277],[416,278],[420,278],[425,279],[429,279],[434,279],[438,280],[443,280],[447,280],[447,280]],[[346,841],[336,837],[326,826],[314,807],[302,780],[291,754],[280,725],[270,693],[259,657],[249,619],[241,585],[232,550],[225,515],[217,479],[211,443],[204,406],[204,406],[230,437],[253,468],[275,499],[294,531],[312,563],[327,596],[343,634],[355,672],[363,709],[369,745],[371,780],[371,780],[369,807],[365,826],[357,837],[346,841],[346,841]]],"advance":371},"g":{"paths":[[[560,221],[566,220],[572,218],[576,214],[581,209],[584,202],[586,194],[588,186],[588,177],[588,177],[588,166],[586,157],[584,148],[581,141],[577,135],[572,129],[566,123],[559,118],[559,118],[519,91],[485,68],[456,48],[433,32],[433,32],[369,-11],[360,-56],[351,-99],[341,-139],[331,-178],[320,-214],[308,-248],[296,-279],[283,-309],[270,-336],[244,-379],[215,-412],[184,-436],[150,-450],[113,-455],[113,-455],[89,-453],[67,-447],[47,-437],[30,-423],[16,-407],[6,-387],[0,-365],[-2,-341],[-2,-341],[2,-305],[12,-267],[30,-229],[54,-188],[72,-164],[94,-139],[120,-112],[150,-83],[184,-53],[222,-21],[264,12],[264,12],[270,51],[261,38],[250,27],[239,18],[226,10],[212,3],[198,-1],[185,-4],[171,-5],[171,-5],[142,-2],[115,6],[92,20],[72,40],[56,64],[44,92],[37,123],[35,158],[35,158],[37,197],[44,236],[56,273],[72,310],[92,344],[115,374],[141,401],[171,425],[202,444],[234,457],[267,465],[301,468],[301,468],[311,467],[319,466],[326,463],[331,460],[334,454],[337,448],[340,439],[343,429],[343,429],[353,431],[364,432],[375,433],[387,433],[387,433],[399,433],[408,431],[416,429],[423,426],[427,421],[430,414],[432,406],[433,396],[433,396],[433,390],[433,385],[432,381],[432,377],[432,377],[429,356],[424,322],[416,277],[407,220],[407,220],[405,208],[403,195],[401,181],[399,168],[396,153],[394,138],[391,123],[389,107],[389,107],[420,130],[450,153],[479,174],[508,194],[537,213],[537,213],[543,217],[549,219],[555,221],[560,221],[560,221]],[[207,96],[218,98],[230,103],[240,112],[251,124],[261,140],[269,158],[276,180],[281,204],[281,204],[313,375],[293,373],[274,367],[255,357],[237,344],[220,327],[206,308],[192,287],[181,263],[172,238],[165,212],[161,185],[160,157],[160,157],[161,143],[163,130],[167,120],[173,111],[179,104],[187,100],[197,97],[207,96],[207,96]],[[124,-358],[137,-354],[151,-343],[165,-324],[181,-298],[193,-271],[205,-239],[217,-200],[229,-157],[241,-107],[241,-107],[205,-139],[175,-170],[150,-199],[130,-226],[115,-252],[105,-276],[98,-298],[96,-319],[96,-319],[96,-327],[98,-334],[100,-341],[103,-347],[106,-352],[111,-355],[117,-357],[124,-358],[124,-358]]],"advance":479},"h":{"paths":[[[603,223],[609,222],[615,220],[619,216],[624,211],[627,204],[629,197],[631,188],[631,178],[631,178],[630,159],[626,143],[620,128],[612,116],[612,116],[589,91],[565,68],[542,47],[518,29],[492,14],[466,4],[437,-3],[407,-5],[407,-5],[383,-3],[362,2],[345,12],[330,25],[319,41],[311,61],[306,84],[304,110],[304,110],[305,127],[308,149],[312,177],[318,210],[318,210],[324,239],[328,263],[330,283],[331,297],[331,297],[330,304],[328,309],[325,312],[320,313],[320,313],[313,311],[304,305],[294,294],[283,280],[271,261],[259,241],[247,217],[235,191],[224,163],[213,135],[204,105],[196,75],[196,75],[183,40],[163,15],[136,0],[102,-5],[102,-5],[88,-4],[77,0],[69,7],[63,17],[58,29],[55,47],[54,68],[53,94],[53,94],[53,109],[53,123],[54,135],[54,145],[54,145],[55,225],[55,264],[57,303],[59,342],[63,382],[67,423],[73,463],[79,504],[87,546],[95,587],[104,626],[114,664],[126,700],[138,734],[151,766],[165,797],[180,827],[205,867],[233,899],[262,922],[294,935],[327,940],[327,940],[349,938],[369,930],[386,918],[402,901],[414,879],[423,855],[428,828],[430,798],[430,798],[428,764],[423,730],[415,695],[404,660],[389,624],[371,589],[355,561],[337,532],[316,502],[294,471],[268,439],[241,405],[211,371],[179,335],[179,335],[178,309],[177,282],[176,255],[176,228],[176,228],[193,269],[211,305],[230,338],[250,367],[270,391],[290,412],[310,430],[330,443],[349,453],[367,460],[385,465],[402,466],[402,466],[430,462],[451,450],[463,429],[467,401],[467,401],[466,378],[462,346],[455,307],[445,260],[445,260],[437,220],[431,188],[427,163],[426,145],[426,145],[428,128],[433,115],[442,108],[455,105],[455,105],[465,107],[477,111],[489,119],[503,130],[517,144],[535,162],[554,183],[576,209],[576,209],[582,215],[589,220],[596,222],[603,223],[603,223]],[[306,841],[297,838],[287,828],[277,812],[266,790],[255,762],[244,729],[234,692],[224,651],[216,615],[208,578],[202,540],[196,501],[190,460],[190,460],[214,490],[236,520],[257,552],[275,585],[293,619],[310,661],[323,701],[330,739],[333,775],[333,775],[333,790],[331,803],[329,815],[326,824],[322,831],[318,837],[312,840],[306,841],[306,841]]],"advance":502},"i":{"paths":[[[179,532],[159,533],[142,537],[128,543],[116,552],[107,562],[100,575],[96,589],[95,606],[95,606],[97,623],[102,638],[110,652],[123,665],[137,675],[153,682],[171,687],[191,688],[191,688],[209,687],[225,684],[239,678],[251,670],[261,660],[268,648],[273,635],[274,619],[274,619],[272,600],[268,583],[259,568],[248,556],[234,545],[218,538],[199,533],[179,532],[179,532]],[[171,-5],[141,-2],[115,7],[93,21],[77,41],[64,66],[54,95],[49,127],[47,163],[47,163],[48,187],[50,214],[53,245],[59,279],[65,313],[72,347],[79,379],[88,410],[88,410],[93,425],[99,437],[105,447],[112,454],[121,459],[132,463],[145,465],[160,466],[160,466],[182,464],[198,458],[208,447],[211,432],[211,432],[210,415],[206,391],[200,357],[192,316],[192,316],[182,265],[174,224],[170,191],[168,167],[168,167],[169,153],[170,141],[173,130],[176,121],[181,114],[187,109],[194,106],[203,105],[203,105],[213,107],[223,111],[235,119],[248,130],[263,144],[280,162],[299,184],[320,209],[320,209],[326,215],[333,220],[340,222],[347,223],[347,223],[353,222],[359,220],[363,216],[368,211],[371,204],[373,197],[375,188],[375,178],[375,178],[374,159],[370,143],[364,128],[356,116],[356,116],[323,79],[291,49],[260,25],[230,8],[200,-2],[171,-5],[171,-5]]],"advance":246},"j":{"paths":[[[155,532],[135,533],[118,537],[104,543],[92,552],[83,562],[76,575],[72,589],[71,606],[71,606],[73,623],[78,638],[86,652],[99,665],[113,675],[129,682],[147,687],[167,688],[167,688],[185,687],[201,684],[215,678],[227,670],[237,660],[244,648],[249,635],[250,619],[250,619],[248,600],[244,583],[235,568],[224,556],[210,545],[194,538],[175,533],[155,532],[155,532]],[[335,221],[341,220],[347,218],[351,214],[356,209],[359,202],[361,194],[363,186],[363,177],[363,177],[363,166],[361,157],[359,148],[356,141],[352,135],[347,129],[341,123],[334,118],[334,118],[309,102],[282,83],[252,63],[220,41],[185,17],[147,-9],[147,-9],[138,-54],[129,-97],[118,-138],[108,-176],[97,-213],[85,-247],[72,-279],[59,-308],[46,-336],[20,-379],[-9,-412],[-41,-436],[-75,-450],[-112,-455],[-112,-455],[-137,-453],[-159,-447],[-178,-437],[-195,-423],[-209,-407],[-219,-387],[-225,-365],[-227,-341],[-227,-341],[-224,-305],[-213,-268],[-196,-229],[-172,-189],[-154,-166],[-133,-140],[-107,-114],[-77,-85],[-44,-55],[-6,-24],[35,9],[35,9],[42,60],[47,98],[52,136],[57,174],[61,212],[64,249],[64,249],[67,279],[72,316],[77,360],[83,410],[83,410],[86,424],[91,435],[97,445],[105,453],[115,458],[128,463],[143,465],[160,466],[160,466],[174,465],[185,464],[193,461],[200,457],[204,452],[207,446],[208,440],[209,432],[209,432],[208,416],[206,392],[203,363],[198,327],[192,284],[185,234],[176,178],[176,178],[166,109],[197,132],[228,154],[257,175],[285,195],[312,213],[312,213],[318,217],[324,219],[330,221],[335,221],[335,221]],[[-101,-358],[-88,-354],[-74,-343],[-59,-325],[-44,-299],[-32,-273],[-20,-240],[-8,-202],[3,-159],[14,-109],[14,-109],[-21,-141],[-51,-171],[-76,-199],[-95,-226],[-110,-252],[-121,-276],[-127,-298],[-129,-319],[-129,-319],[-127,-336],[-122,-348],[-113,-356],[-101,-358],[-101,-358]]],"advance":254},"k":{"paths":[[[626,223],[632,222],[638,220],[642,216],[647,211],[650,204],[652,197],[654,188],[654,178],[654,178],[653,159],[649,143],[643,128],[635,116],[635,116],[612,90],[590,67],[567,46],[544,28],[520,14],[494,3],[465,-3],[435,-5],[435,-5],[398,-2],[366,6],[336,20],[311,39],[290,63],[276,90],[267,121],[264,156],[264,156],[267,174],[274,190],[287,202],[304,212],[304,212],[324,222],[342,232],[356,242],[367,253],[375,264],[381,276],[385,290],[386,305],[386,305],[386,313],[384,321],[382,327],[379,332],[375,336],[370,339],[365,340],[360,341],[360,341],[346,339],[332,331],[316,319],[301,302],[285,281],[269,257],[254,231],[240,202],[227,171],[215,139],[205,107],[196,75],[196,75],[190,53],[184,36],[178,22],[171,12],[162,4],[152,-1],[139,-4],[125,-5],[125,-5],[111,-4],[98,1],[88,8],[80,18],[73,30],[67,46],[63,65],[60,87],[58,113],[56,145],[55,182],[55,225],[55,225],[55,264],[57,303],[59,342],[63,382],[67,423],[73,463],[79,504],[87,546],[95,587],[104,626],[114,664],[126,700],[138,734],[151,766],[165,797],[180,827],[205,867],[233,899],[262,922],[294,935],[327,940],[327,940],[349,938],[369,930],[386,918],[402,901],[414,879],[423,855],[428,828],[430,798],[430,798],[428,764],[423,730],[415,695],[404,660],[389,624],[371,589],[355,561],[337,532],[316,502],[294,471],[268,439],[241,405],[211,371],[179,335],[179,335],[178,309],[177,282],[176,255],[176,228],[176,228],[192,268],[210,304],[228,336],[246,364],[266,389],[286,410],[317,434],[346,452],[375,462],[402,466],[402,466],[426,464],[447,458],[466,447],[483,432],[496,414],[505,394],[511,372],[513,348],[513,348],[511,321],[506,295],[497,271],[485,247],[469,225],[447,204],[421,184],[389,165],[389,165],[392,152],[397,141],[404,130],[414,122],[424,114],[436,109],[449,106],[463,105],[463,105],[478,107],[494,111],[508,119],[523,129],[539,143],[557,161],[577,183],[599,209],[599,209],[605,215],[612,220],[619,222],[626,223],[626,223]],[[306,841],[297,838],[287,828],[277,812],[266,790],[255,762],[244,729],[234,692],[224,651],[216,615],[208,578],[202,540],[196,501],[190,460],[190,460],[214,490],[236,520],[257,552],[275,585],[293,619],[310,661],[323,701],[330,739],[333,775],[333,775],[333,790],[331,803],[329,815],[326,824],[322,831],[318,837],[312,840],[306,841],[306,841]]],"advance":525},"l":{"paths":[[[427,223],[433,222],[439,220],[443,216],[448,211],[451,204],[453,197],[455,188],[455,178],[455,178],[454,159],[450,143],[444,128],[436,116],[436,116],[414,91],[391,68],[367,47],[343,29],[316,14],[289,4],[259,-3],[228,-5],[228,-5],[187,0],[151,15],[122,40],[98,75],[85,103],[74,134],[66,167],[60,203],[56,241],[55,282],[55,282],[56,318],[58,354],[61,393],[65,433],[71,474],[78,516],[87,560],[96,604],[107,646],[119,686],[132,724],[147,760],[163,795],[180,828],[205,868],[232,900],[262,922],[293,936],[326,940],[326,940],[349,937],[369,929],[386,915],[402,896],[414,871],[422,841],[427,807],[429,768],[429,768],[428,733],[424,697],[417,659],[407,620],[395,579],[381,536],[363,492],[348,457],[331,422],[314,388],[295,353],[275,318],[254,284],[232,250],[209,215],[184,181],[184,181],[188,162],[193,146],[200,133],[207,123],[216,115],[226,109],[237,106],[249,105],[249,105],[269,106],[288,111],[305,118],[321,129],[338,142],[356,160],[377,183],[400,209],[400,209],[406,215],[413,220],[420,222],[427,223],[427,223]],[[304,841],[292,836],[280,820],[266,794],[252,758],[243,729],[233,698],[225,665],[216,630],[209,592],[201,552],[194,511],[189,471],[184,432],[181,392],[178,354],[177,316],[177,316],[197,349],[215,383],[233,416],[249,450],[264,483],[277,517],[290,551],[303,589],[313,627],[322,663],[327,698],[331,732],[332,765],[332,765],[330,798],[325,822],[316,836],[304,841],[304,841]]],"advance":326},"m":{"paths":[[[119,-5],[101,-2],[87,5],[75,18],[66,35],[59,58],[54,87],[51,122],[50,163],[50,163],[51,206],[54,248],[59,290],[66,331],[76,371],[87,410],[87,410],[92,424],[99,435],[107,445],[117,453],[128,458],[141,463],[157,465],[174,466],[174,466],[183,466],[191,465],[197,463],[202,461],[206,458],[208,454],[210,448],[210,442],[210,442],[209,432],[206,416],[202,396],[195,370],[195,370],[190,351],[186,333],[182,316],[179,301],[176,285],[174,267],[171,248],[169,227],[169,227],[183,265],[199,299],[215,331],[234,359],[252,384],[272,406],[291,425],[311,440],[330,451],[349,459],[367,464],[385,466],[385,466],[401,465],[415,462],[426,457],[435,450],[441,441],[445,430],[448,416],[449,401],[449,401],[448,382],[444,356],[438,324],[430,285],[430,285],[426,268],[423,254],[421,241],[419,231],[419,231],[436,270],[454,306],[472,337],[491,365],[510,389],[530,410],[560,435],[589,452],[617,463],[644,466],[644,466],[672,462],[693,450],[705,429],[709,401],[709,401],[708,378],[704,346],[697,307],[687,260],[687,260],[679,220],[673,188],[669,163],[668,145],[668,145],[670,128],[675,115],[684,108],[697,105],[697,105],[707,107],[719,111],[731,119],[745,130],[759,144],[777,162],[796,183],[818,209],[818,209],[824,215],[831,220],[838,222],[845,223],[845,223],[851,222],[857,220],[861,216],[866,211],[869,204],[871,197],[873,188],[873,178],[873,178],[872,159],[868,143],[862,128],[854,116],[854,116],[832,91],[809,68],[786,47],[762,29],[736,14],[709,4],[680,-3],[649,-5],[649,-5],[625,-3],[604,2],[587,12],[572,25],[561,41],[553,61],[548,84],[546,110],[546,110],[547,127],[550,149],[554,177],[560,210],[560,210],[566,239],[570,263],[572,283],[573,297],[573,297],[572,304],[570,309],[567,312],[562,313],[562,313],[555,311],[546,305],[536,294],[525,280],[513,261],[501,241],[489,217],[477,191],[466,163],[455,135],[446,105],[438,75],[438,75],[432,53],[426,35],[420,21],[413,11],[404,4],[394,-1],[381,-4],[366,-5],[366,-5],[351,-3],[337,3],[326,13],[317,27],[309,43],[304,61],[301,81],[300,103],[300,103],[301,124],[303,150],[306,179],[310,213],[310,213],[314,242],[316,266],[318,284],[318,297],[318,297],[317,304],[315,309],[312,312],[307,313],[307,313],[299,311],[290,304],[280,293],[269,277],[258,258],[246,236],[235,212],[225,185],[214,157],[205,130],[197,102],[190,75],[190,75],[184,53],[178,36],[172,22],[165,12],[156,4],[146,-1],[133,-4],[119,-5],[119,-5]]],"advance":744},"n":{"paths":[[[119,-5],[101,-2],[87,5],[75,18],[66,35],[59,58],[54,87],[51,122],[50,163],[50,163],[51,206],[54,248],[59,290],[66,331],[76,371],[87,410],[87,410],[92,424],[99,435],[107,445],[117,453],[128,458],[141,463],[157,465],[174,466],[174,466],[183,466],[191,465],[197,463],[202,461],[206,458],[208,454],[210,448],[210,442],[210,442],[209,432],[206,416],[202,396],[195,370],[195,370],[190,351],[186,333],[182,316],[179,300],[176,284],[174,267],[171,247],[169,226],[169,226],[186,267],[204,304],[223,337],[243,366],[263,391],[284,412],[304,430],[324,443],[343,453],[361,460],[379,465],[396,466],[396,466],[424,462],[445,450],[457,429],[461,401],[461,401],[460,378],[456,346],[449,307],[439,260],[439,260],[431,220],[425,188],[421,163],[420,145],[420,145],[422,128],[427,115],[436,108],[449,105],[449,105],[459,107],[471,111],[483,119],[497,130],[511,144],[529,162],[548,183],[570,209],[570,209],[576,215],[583,220],[590,222],[597,223],[597,223],[603,222],[609,220],[613,216],[618,211],[621,204],[623,197],[625,188],[625,178],[625,178],[624,159],[620,143],[614,128],[606,116],[606,116],[584,91],[561,68],[538,47],[514,29],[488,14],[461,4],[432,-3],[401,-5],[401,-5],[377,-3],[356,2],[339,12],[324,25],[313,41],[305,61],[300,84],[298,110],[298,110],[299,127],[302,149],[306,177],[312,210],[312,210],[318,239],[322,263],[324,283],[325,297],[325,297],[324,304],[322,309],[319,312],[314,313],[314,313],[307,311],[298,305],[289,294],[278,280],[266,261],[254,241],[242,217],[230,191],[218,163],[207,135],[198,105],[190,75],[190,75],[184,53],[178,36],[172,22],[165,12],[156,4],[146,-1],[133,-4],[119,-5],[119,-5]]],"advance":496},"o":{"paths":[[[558,307],[564,306],[570,304],[574,300],[578,294],[581,287],[583,279],[585,271],[585,261],[585,261],[583,239],[578,223],[569,211],[556,204],[556,204],[525,195],[493,188],[459,183],[424,180],[424,180],[412,140],[396,104],[375,73],[349,46],[320,23],[289,8],[257,-2],[222,-5],[222,-5],[193,-3],[166,2],[142,11],[120,24],[100,40],[82,58],[67,78],[55,101],[45,126],[39,151],[34,178],[33,205],[33,205],[35,242],[40,277],[49,310],[62,341],[78,369],[97,394],[118,415],[142,434],[168,448],[196,459],[225,465],[255,467],[255,467],[291,464],[324,454],[352,437],[378,415],[398,387],[414,356],[426,322],[432,285],[432,285],[457,287],[484,292],[513,297],[544,305],[544,305],[548,306],[552,307],[555,307],[558,307],[558,307]],[[230,101],[245,103],[260,108],[273,116],[286,127],[296,141],[305,159],[312,179],[317,202],[317,202],[302,213],[290,226],[279,241],[270,257],[262,274],[257,292],[254,310],[253,329],[253,329],[253,337],[254,345],[255,353],[256,361],[256,361],[251,361],[232,359],[214,351],[199,339],[185,323],[173,301],[165,276],[160,247],[158,214],[158,214],[159,188],[163,166],[170,146],[180,130],[191,117],[203,108],[216,103],[230,101],[230,101]]],"advance":451},"p":{"paths":[[[582,223],[588,222],[594,220],[598,216],[603,211],[606,204],[608,197],[610,188],[610,178],[610,178],[609,159],[605,143],[599,128],[591,116],[591,116],[569,91],[546,68],[523,47],[499,29],[473,14],[446,4],[417,-3],[386,-5],[386,-5],[361,-3],[338,5],[318,16],[300,33],[300,33],[271,17],[242,5],[212,-2],[181,-5],[181,-5],[177,-52],[172,-98],[167,-141],[160,-182],[152,-221],[143,-259],[133,-294],[122,-327],[102,-374],[78,-410],[51,-436],[21,-452],[-13,-457],[-13,-457],[-38,-455],[-60,-447],[-78,-435],[-93,-418],[-104,-397],[-112,-371],[-117,-343],[-119,-310],[-119,-310],[-118,-276],[-114,-241],[-108,-204],[-99,-165],[-88,-124],[-74,-81],[-62,-48],[-48,-15],[-33,20],[-17,56],[1,92],[21,129],[42,167],[65,206],[65,206],[65,261],[65,309],[64,349],[64,383],[63,409],[63,409],[64,423],[68,435],[76,446],[86,455],[99,462],[113,468],[129,471],[146,472],[146,472],[156,471],[164,470],[171,467],[177,464],[181,458],[184,451],[186,441],[187,430],[187,430],[187,418],[187,408],[188,400],[188,393],[188,393],[204,412],[220,427],[235,440],[251,451],[267,458],[283,464],[300,467],[317,468],[317,468],[344,465],[368,457],[389,443],[409,423],[424,399],[435,371],[442,340],[444,305],[444,305],[443,279],[440,253],[434,227],[427,202],[418,178],[407,154],[394,132],[380,111],[380,111],[390,108],[399,107],[408,105],[415,105],[415,105],[431,107],[447,111],[463,119],[478,129],[494,143],[512,161],[533,183],[555,209],[555,209],[561,215],[568,220],[575,222],[582,223],[582,223]],[[186,91],[204,96],[221,105],[237,116],[253,131],[267,147],[280,166],[291,186],[301,209],[309,232],[315,256],[318,281],[319,306],[319,306],[318,320],[316,332],[312,343],[307,352],[301,358],[293,363],[285,366],[275,367],[275,367],[256,362],[235,348],[213,324],[188,291],[188,291],[188,266],[187,237],[187,202],[187,162],[187,162],[187,140],[187,121],[186,105],[186,91],[186,91]],[[-5,-359],[8,-352],[20,-330],[30,-293],[40,-241],[45,-207],[49,-170],[53,-130],[56,-88],[59,-44],[61,2],[63,51],[63,51],[47,11],[31,-28],[18,-66],[6,-103],[-5,-140],[-16,-184],[-24,-224],[-28,-260],[-30,-293],[-30,-293],[-30,-308],[-28,-321],[-26,-333],[-22,-342],[-19,-349],[-14,-355],[-10,-358],[-5,-359],[-5,-359]]],"advance":481},"q":{"paths":[[[609,192],[619,190],[626,184],[631,175],[632,161],[632,161],[631,143],[628,126],[622,112],[615,100],[605,90],[594,84],[581,79],[567,78],[567,78],[530,79],[524,79],[518,80],[510,80],[501,80],[501,80],[503,52],[504,23],[505,-5],[505,-34],[505,-34],[504,-76],[502,-117],[498,-156],[492,-194],[485,-230],[476,-264],[466,-297],[443,-346],[415,-381],[381,-402],[342,-409],[342,-409],[315,-405],[292,-393],[272,-372],[256,-343],[243,-309],[233,-271],[228,-229],[226,-184],[226,-184],[227,-145],[229,-106],[233,-68],[238,-29],[244,9],[252,47],[252,47],[234,24],[213,8],[189,-2],[163,-5],[163,-5],[137,-2],[113,7],[91,21],[72,41],[56,66],[44,94],[37,125],[35,160],[35,160],[37,199],[44,237],[56,274],[73,310],[93,344],[116,374],[143,401],[173,425],[204,444],[237,457],[271,465],[306,468],[306,468],[317,467],[327,464],[336,459],[343,452],[343,452],[348,467],[354,479],[362,488],[370,495],[380,500],[392,503],[405,505],[420,506],[420,506],[436,505],[448,504],[458,500],[466,496],[470,490],[474,484],[476,476],[476,467],[476,467],[475,459],[473,447],[469,431],[464,412],[458,392],[453,375],[450,363],[447,354],[447,354],[439,325],[430,295],[422,263],[413,230],[404,197],[396,165],[389,135],[383,106],[383,106],[375,61],[367,18],[361,-24],[357,-65],[354,-104],[352,-141],[351,-177],[351,-177],[351,-199],[353,-220],[355,-238],[359,-255],[363,-270],[367,-280],[372,-286],[378,-288],[378,-288],[383,-286],[388,-279],[394,-269],[400,-254],[405,-236],[410,-214],[415,-190],[419,-163],[423,-134],[425,-104],[427,-74],[427,-42],[427,-42],[427,-5],[425,30],[423,62],[420,93],[420,93],[420,96],[419,100],[419,104],[419,109],[419,109],[420,125],[423,139],[428,152],[436,164],[445,174],[455,181],[468,185],[482,186],[482,186],[488,186],[503,187],[526,188],[558,189],[558,189],[572,190],[586,191],[598,192],[609,192],[609,192]],[[203,96],[214,98],[226,103],[236,112],[247,125],[257,139],[265,156],[272,174],[277,193],[277,193],[320,375],[298,373],[278,367],[258,357],[240,344],[222,328],[207,309],[193,288],[182,265],[172,239],[165,214],[161,187],[160,160],[160,160],[161,145],[163,133],[166,122],[172,113],[178,105],[185,100],[194,97],[203,96],[203,96]]],"advance":500},"r":{"paths":[[[119,-5],[101,-2],[87,5],[75,18],[66,35],[59,58],[54,87],[51,122],[50,163],[50,163],[51,206],[54,248],[59,290],[66,331],[76,371],[87,410],[87,410],[92,424],[99,435],[107,445],[117,453],[128,458],[141,463],[157,465],[174,466],[174,466],[183,466],[191,465],[197,463],[202,461],[206,458],[208,454],[210,448],[210,442],[210,442],[209,432],[206,416],[202,396],[195,370],[195,370],[190,351],[186,333],[182,316],[179,300],[176,284],[174,267],[171,247],[169,226],[169,226],[186,267],[204,304],[223,337],[243,366],[263,391],[284,412],[304,430],[324,443],[343,453],[361,460],[379,465],[396,466],[396,466],[424,462],[445,450],[457,429],[461,401],[461,401],[460,392],[459,379],[456,361],[452,338],[452,338],[449,320],[446,306],[445,295],[444,288],[444,288],[446,273],[450,262],[458,255],[469,253],[469,253],[484,256],[501,264],[520,278],[541,297],[541,297],[548,303],[554,307],[561,309],[568,310],[568,310],[574,309],[580,307],[584,304],[589,299],[592,292],[594,285],[596,277],[596,268],[596,268],[595,251],[591,235],[585,222],[576,210],[576,210],[561,196],[546,183],[529,171],[511,161],[491,152],[472,145],[452,141],[431,140],[431,140],[406,142],[384,147],[366,155],[351,167],[338,182],[330,199],[325,218],[323,240],[323,240],[323,248],[324,255],[325,263],[326,270],[326,270],[327,279],[328,287],[328,293],[328,297],[328,297],[327,304],[325,309],[322,312],[317,313],[317,313],[309,311],[300,305],[289,294],[278,280],[265,261],[253,241],[241,217],[229,191],[218,163],[207,135],[198,105],[190,75],[190,75],[184,53],[178,36],[172,22],[165,12],[156,4],[146,-1],[133,-4],[119,-5],[119,-5]]],"advance":455},"s":{"paths":[[[234,-27],[210,-25],[188,-21],[170,-13],[155,-3],[142,9],[134,23],[129,36],[127,51],[127,51],[128,64],[132,75],[138,86],[146,96],[157,104],[170,110],[185,114],[202,115],[202,115],[209,115],[216,114],[224,114],[233,113],[241,111],[248,110],[254,110],[259,109],[259,109],[258,122],[256,134],[252,146],[248,158],[242,169],[236,181],[229,192],[221,203],[213,213],[206,223],[198,232],[191,240],[191,240],[176,212],[160,186],[145,163],[130,142],[114,123],[98,104],[81,86],[63,68],[63,68],[54,60],[45,55],[35,51],[25,50],[25,50],[17,51],[11,53],[4,56],[-1,62],[-5,68],[-8,74],[-10,82],[-11,90],[-11,90],[-10,100],[-7,109],[-3,118],[3,127],[3,127],[16,143],[42,176],[64,205],[83,232],[99,255],[99,255],[108,271],[118,289],[128,309],[139,333],[150,357],[162,382],[173,407],[184,433],[184,433],[196,452],[213,466],[236,474],[263,477],[263,477],[276,477],[287,476],[295,474],[302,472],[307,469],[310,466],[312,461],[313,456],[313,456],[313,453],[312,448],[311,443],[309,437],[307,431],[304,424],[301,418],[298,411],[298,411],[290,394],[285,378],[281,363],[280,350],[280,350],[281,342],[283,334],[286,326],[291,317],[296,307],[304,297],[313,285],[323,272],[323,272],[338,252],[351,233],[362,216],[372,201],[379,185],[384,170],[387,153],[388,136],[388,136],[388,131],[388,124],[387,117],[386,108],[386,108],[412,121],[439,143],[469,172],[501,209],[501,209],[507,215],[514,220],[521,222],[528,223],[528,223],[534,222],[540,220],[544,216],[549,211],[552,204],[554,197],[556,188],[556,178],[556,178],[555,160],[551,144],[545,129],[537,116],[537,116],[512,87],[488,64],[465,45],[442,32],[417,22],[391,14],[361,9],[329,7],[329,7],[308,-8],[285,-18],[261,-25],[234,-27],[234,-27]]],"advance":427},"t":{"paths":[[[494,223],[500,222],[506,220],[510,216],[515,211],[518,204],[520,197],[522,188],[522,178],[522,178],[521,159],[517,143],[511,128],[503,116],[503,116],[481,91],[458,68],[434,47],[409,29],[383,14],[354,4],[324,-3],[292,-5],[292,-5],[249,-1],[211,9],[179,27],[151,52],[128,84],[111,123],[98,169],[91,222],[88,282],[88,282],[88,304],[89,326],[90,349],[91,371],[91,371],[52,371],[38,372],[27,374],[18,377],[12,382],[7,388],[4,396],[2,406],[1,417],[1,417],[4,442],[12,459],[26,470],[46,473],[46,473],[103,473],[111,516],[119,558],[130,598],[142,637],[155,674],[173,717],[194,756],[216,790],[240,819],[265,843],[291,860],[318,870],[346,873],[346,873],[366,871],[384,864],[399,852],[412,836],[423,816],[430,794],[435,770],[436,743],[436,743],[434,705],[428,668],[418,632],[404,598],[385,565],[363,533],[336,502],[306,473],[306,473],[418,473],[425,473],[432,471],[437,469],[441,466],[444,462],[446,456],[448,449],[448,440],[448,440],[441,410],[420,388],[384,375],[335,371],[335,371],[213,371],[212,347],[212,327],[211,308],[211,293],[211,293],[213,245],[217,205],[225,172],[236,147],[250,129],[267,116],[288,108],[313,105],[313,105],[334,107],[354,112],[372,120],[389,131],[406,146],[425,164],[445,185],[467,209],[467,209],[473,215],[480,220],[487,222],[494,223],[494,223]],[[319,777],[311,775],[303,768],[295,756],[286,740],[276,719],[268,695],[259,667],[251,636],[243,601],[235,565],[229,528],[223,488],[223,488],[251,514],[275,542],[295,572],[312,603],[324,634],[334,663],[339,691],[341,718],[341,718],[340,744],[336,762],[329,773],[319,777],[319,777]]],"advance":393},"u":{"paths":[[[150,-5],[129,-2],[109,5],[92,18],[77,37],[64,59],[55,83],[50,110],[48,140],[48,140],[49,177],[51,212],[54,245],[58,278],[64,309],[71,342],[80,375],[91,410],[91,410],[97,424],[103,436],[111,445],[119,453],[129,459],[142,463],[158,465],[176,466],[176,466],[186,466],[195,464],[201,462],[207,459],[210,455],[213,450],[214,445],[215,438],[215,438],[214,432],[212,421],[209,405],[204,384],[204,384],[199,366],[195,349],[191,332],[188,317],[188,317],[179,269],[173,230],[169,199],[168,177],[168,177],[168,167],[169,159],[171,153],[173,148],[176,144],[180,141],[184,140],[189,139],[189,139],[197,141],[206,147],[216,156],[227,169],[238,186],[250,207],[262,231],[275,260],[287,292],[300,328],[312,367],[324,410],[324,410],[329,424],[334,436],[341,445],[349,453],[358,459],[369,463],[383,465],[398,466],[398,466],[409,466],[418,465],[425,463],[430,461],[434,457],[437,453],[438,447],[439,440],[439,440],[437,422],[433,393],[425,354],[414,303],[414,303],[402,245],[393,200],[388,166],[386,145],[386,145],[387,136],[388,128],[391,121],[394,116],[398,111],[403,108],[409,106],[415,105],[415,105],[425,107],[437,111],[449,119],[463,130],[477,144],[495,162],[514,183],[536,209],[536,209],[542,215],[549,220],[556,222],[563,223],[563,223],[569,222],[575,220],[579,216],[584,211],[587,204],[589,197],[591,188],[591,178],[591,178],[590,159],[586,143],[580,128],[572,116],[572,116],[550,91],[527,68],[504,47],[480,29],[454,14],[427,4],[398,-3],[367,-5],[367,-5],[345,-3],[325,4],[309,16],[297,32],[287,52],[280,77],[275,104],[274,136],[274,136],[264,104],[253,76],[239,52],[223,32],[206,16],[188,4],[169,-3],[150,-5],[150,-5]]],"advance":462},"v":{"paths":[[[543,304],[545,304],[547,305],[550,305],[553,305],[553,305],[560,304],[566,303],[572,299],[576,295],[580,290],[582,283],[584,276],[584,268],[584,268],[583,253],[581,240],[577,229],[572,220],[565,211],[557,204],[547,199],[536,194],[536,194],[513,187],[489,183],[464,180],[438,179],[438,179],[416,180],[395,182],[375,186],[355,191],[355,191],[340,167],[325,143],[308,119],[291,94],[291,94],[272,68],[254,46],[237,29],[222,16],[207,7],[191,0],[174,-4],[156,-5],[156,-5],[137,-3],[119,3],[104,13],[92,27],[81,45],[72,68],[66,96],[62,128],[62,128],[58,174],[55,217],[53,259],[51,299],[50,337],[50,373],[50,373],[50,408],[52,423],[55,436],[61,446],[68,454],[78,460],[89,464],[103,466],[119,467],[119,467],[131,466],[142,464],[150,461],[158,456],[163,449],[167,440],[169,430],[170,417],[170,417],[170,387],[171,355],[172,321],[174,285],[175,246],[178,206],[181,163],[184,118],[184,118],[207,152],[227,183],[245,212],[261,237],[274,260],[274,260],[267,275],[263,292],[260,310],[259,329],[259,329],[260,346],[263,363],[267,379],[274,395],[282,410],[292,424],[303,436],[315,447],[328,456],[343,462],[358,466],[374,467],[374,467],[388,466],[400,462],[411,455],[421,447],[429,435],[435,421],[438,405],[439,387],[439,387],[438,364],[433,339],[426,312],[415,284],[415,284],[436,286],[459,289],[486,293],[516,299],[516,299],[543,304]]],"advance":449},"w":{"paths":[[[794,304],[796,304],[798,305],[801,305],[804,305],[804,305],[811,304],[817,303],[823,299],[827,295],[831,290],[833,283],[835,276],[835,268],[835,268],[834,253],[832,240],[828,229],[823,220],[816,211],[808,204],[798,199],[787,194],[787,194],[764,187],[740,183],[715,180],[689,179],[689,179],[667,180],[646,182],[626,186],[606,191],[606,191],[591,167],[576,143],[559,119],[542,94],[542,94],[523,68],[505,46],[488,29],[474,16],[459,7],[443,0],[427,-4],[409,-5],[409,-5],[390,-3],[374,3],[360,12],[349,26],[339,44],[332,67],[326,95],[323,128],[323,128],[318,201],[303,162],[289,127],[275,98],[263,73],[250,53],[238,36],[226,22],[214,12],[201,5],[187,-1],[172,-4],[156,-5],[156,-5],[137,-3],[119,3],[104,13],[92,27],[81,45],[72,68],[66,96],[62,128],[62,128],[58,174],[55,217],[53,259],[51,299],[50,337],[50,373],[50,373],[50,408],[52,423],[55,436],[61,446],[68,454],[78,460],[89,464],[103,466],[119,467],[119,467],[131,466],[142,464],[150,461],[158,456],[163,449],[167,440],[169,430],[170,417],[170,417],[170,387],[171,355],[172,321],[174,285],[175,246],[178,206],[181,163],[184,118],[184,118],[201,154],[217,190],[233,227],[249,264],[265,301],[280,339],[295,377],[309,416],[309,416],[315,430],[321,441],[328,450],[336,457],[344,461],[353,464],[362,466],[373,467],[373,467],[385,466],[396,464],[404,461],[411,456],[415,449],[418,441],[420,430],[421,417],[421,417],[421,387],[422,355],[423,321],[425,285],[426,246],[429,206],[432,163],[435,118],[435,118],[458,152],[478,183],[496,212],[512,237],[525,260],[525,260],[518,275],[514,292],[511,310],[510,329],[510,329],[511,346],[514,363],[518,379],[525,395],[533,410],[543,424],[554,436],[566,447],[579,456],[594,462],[609,466],[625,467],[625,467],[639,466],[651,462],[662,455],[672,447],[680,435],[686,421],[689,405],[690,387],[690,387],[689,364],[684,339],[677,312],[666,284],[666,284],[687,286],[710,289],[737,293],[767,299],[767,299],[794,304]]],"advance":700},"x":{"paths":[[[630,223],[636,222],[642,220],[646,216],[651,211],[654,204],[656,197],[658,188],[658,178],[658,178],[657,159],[653,143],[647,128],[639,116],[639,116],[616,91],[593,68],[568,48],[543,30],[515,14],[487,4],[456,-3],[424,-5],[424,-5],[399,-4],[376,0],[354,6],[334,14],[315,25],[298,37],[284,52],[271,68],[271,68],[241,37],[209,14],[174,1],[136,-4],[136,-4],[110,-2],[87,4],[66,14],[49,28],[35,45],[25,65],[19,88],[17,113],[17,113],[18,137],[23,158],[30,177],[40,194],[53,208],[68,217],[85,223],[105,225],[105,225],[121,223],[132,218],[139,210],[141,198],[141,198],[141,194],[141,188],[140,181],[139,173],[139,173],[138,157],[137,145],[136,136],[136,132],[136,132],[138,119],[143,110],[151,104],[162,102],[162,102],[171,103],[181,108],[190,115],[199,125],[207,137],[215,151],[221,168],[228,186],[233,206],[236,227],[238,249],[239,272],[239,272],[238,289],[237,305],[234,320],[230,333],[225,343],[220,351],[214,355],[208,357],[208,357],[203,357],[199,356],[195,354],[192,352],[190,348],[187,344],[185,339],[182,333],[182,333],[179,325],[175,319],[171,313],[166,308],[160,303],[152,300],[143,299],[131,298],[131,298],[121,299],[111,302],[103,307],[96,314],[90,322],[86,333],[84,346],[83,361],[83,361],[85,385],[91,407],[100,425],[114,441],[131,454],[150,463],[171,468],[194,470],[194,470],[215,469],[234,465],[253,458],[270,450],[286,438],[300,424],[312,408],[322,390],[322,390],[337,409],[354,425],[371,439],[390,450],[408,459],[427,465],[445,469],[463,470],[463,470],[481,469],[497,466],[511,460],[523,452],[531,442],[538,429],[542,413],[543,394],[543,394],[542,373],[539,354],[533,337],[526,324],[517,312],[507,304],[497,300],[485,298],[485,298],[475,299],[467,300],[460,303],[455,307],[451,312],[448,318],[445,325],[443,333],[443,333],[442,339],[441,344],[439,348],[437,351],[435,354],[432,356],[428,357],[423,357],[423,357],[417,356],[411,351],[404,344],[398,335],[391,322],[385,308],[380,293],[375,275],[370,256],[367,237],[366,218],[365,198],[365,198],[366,176],[371,156],[378,140],[388,126],[400,114],[414,106],[431,102],[449,100],[449,100],[468,102],[487,107],[505,115],[523,127],[540,142],[560,160],[581,183],[603,209],[603,209],[609,215],[616,220],[623,222],[630,223],[630,223]]],"advance":529},"y":{"paths":[[[560,221],[566,220],[572,218],[576,214],[581,209],[584,202],[586,194],[588,186],[588,177],[588,177],[588,166],[586,157],[584,148],[581,141],[577,135],[572,129],[566,123],[559,118],[559,118],[367,-11],[358,-56],[349,-99],[339,-139],[329,-178],[318,-214],[306,-248],[294,-279],[281,-309],[268,-336],[242,-379],[213,-412],[182,-436],[148,-450],[111,-455],[111,-455],[87,-453],[65,-447],[45,-437],[28,-423],[14,-407],[4,-387],[-2,-365],[-4,-341],[-4,-341],[-3,-317],[1,-293],[8,-269],[18,-245],[31,-220],[48,-192],[71,-163],[98,-132],[118,-111],[142,-88],[168,-64],[197,-40],[229,-14],[263,13],[263,13],[266,36],[270,57],[274,81],[278,110],[282,142],[282,142],[271,108],[258,79],[243,53],[226,33],[208,16],[189,4],[170,-3],[150,-5],[150,-5],[129,-2],[109,5],[92,18],[77,37],[64,59],[55,83],[50,110],[48,140],[48,140],[49,177],[51,212],[54,245],[58,278],[64,309],[71,342],[80,375],[91,410],[91,410],[97,424],[103,436],[111,445],[119,453],[129,459],[142,463],[158,465],[176,466],[176,466],[186,466],[195,464],[201,462],[207,459],[210,455],[213,450],[214,445],[215,438],[215,438],[214,432],[212,421],[209,405],[204,384],[204,384],[199,366],[195,349],[191,332],[188,317],[188,317],[184,297],[181,277],[177,257],[174,239],[171,221],[170,204],[168,190],[168,177],[168,177],[169,160],[173,149],[180,141],[189,139],[189,139],[197,141],[206,147],[216,156],[227,169],[238,186],[250,207],[262,231],[275,260],[287,292],[300,328],[312,367],[324,410],[324,410],[329,424],[334,436],[341,445],[349,453],[358,459],[369,463],[383,465],[398,466],[398,466],[409,466],[418,465],[425,463],[430,460],[434,457],[437,452],[438,447],[439,440],[439,440],[438,425],[435,400],[430,366],[422,322],[413,268],[413,268],[387,107],[418,130],[448,152],[478,173],[508,193],[537,213],[537,213],[543,217],[549,219],[555,221],[560,221],[560,221]],[[122,-358],[135,-354],[149,-343],[163,-325],[178,-300],[190,-274],[203,-241],[215,-203],[228,-158],[240,-107],[240,-107],[204,-139],[174,-169],[148,-198],[129,-225],[113,-251],[103,-276],[96,-298],[94,-319],[94,-319],[94,-327],[96,-334],[98,-341],[101,-347],[104,-352],[109,-355],[115,-357],[122,-358],[122,-358]]],"advance":479},"z":{"paths":[[[547,223],[553,222],[559,220],[563,216],[568,211],[571,204],[573,197],[575,188],[575,178],[575,178],[574,160],[570,144],[564,129],[556,116],[556,116],[531,87],[503,62],[473,39],[440,20],[404,5],[366,-6],[325,-13],[283,-15],[283,-15],[250,-14],[220,-10],[191,-3],[165,6],[141,17],[121,30],[103,45],[89,62],[77,80],[69,99],[64,120],[62,141],[62,141],[65,173],[75,203],[92,232],[115,258],[138,278],[165,298],[195,318],[229,337],[267,356],[267,356],[103,352],[93,353],[84,355],[76,360],[70,368],[64,376],[61,386],[59,396],[58,407],[58,407],[59,419],[61,430],[64,440],[70,450],[76,458],[83,463],[92,467],[101,468],[101,468],[126,468],[155,466],[187,464],[224,461],[224,461],[234,460],[247,460],[263,458],[283,457],[303,456],[322,455],[339,454],[354,454],[354,454],[360,455],[369,456],[379,459],[392,462],[392,462],[395,463],[399,464],[405,465],[412,467],[418,469],[425,470],[431,471],[436,471],[436,471],[444,470],[451,468],[457,463],[463,457],[467,449],[470,439],[472,428],[473,414],[473,414],[472,399],[469,386],[465,374],[458,364],[449,355],[439,347],[426,339],[411,332],[411,332],[376,316],[343,300],[313,283],[285,266],[260,249],[234,226],[215,204],[204,182],[200,160],[200,160],[202,147],[207,135],[215,124],[226,114],[241,106],[258,101],[279,97],[303,96],[303,96],[331,98],[359,103],[388,112],[417,124],[445,140],[471,159],[496,182],[520,209],[520,209],[526,215],[533,220],[540,222],[547,223],[547,223]]],"advance":445},"ç":{"paths":[[[469,223],[475,222],[481,220],[485,216],[490,211],[493,204],[495,197],[497,188],[497,178],[497,178],[496,160],[492,144],[486,129],[478,116],[478,116],[460,96],[441,77],[421,61],[400,46],[377,32],[354,21],[331,11],[307,4],[307,4],[324,-14],[336,-35],[344,-59],[346,-86],[346,-86],[345,-109],[340,-131],[333,-151],[324,-170],[311,-188],[296,-204],[279,-217],[259,-229],[236,-238],[212,-245],[187,-249],[159,-250],[159,-250],[141,-250],[125,-249],[110,-247],[97,-245],[97,-245],[80,-240],[68,-230],[60,-218],[58,-201],[58,-201],[61,-181],[68,-167],[81,-159],[98,-156],[98,-156],[102,-156],[105,-156],[108,-157],[111,-157],[111,-157],[124,-159],[138,-160],[151,-161],[164,-161],[164,-161],[183,-160],[200,-157],[214,-152],[227,-144],[236,-135],[243,-124],[248,-110],[249,-94],[249,-94],[248,-82],[244,-72],[237,-62],[228,-54],[216,-48],[202,-44],[187,-41],[169,-40],[169,-40],[157,-40],[146,-38],[137,-36],[129,-33],[123,-29],[119,-23],[116,-17],[115,-9],[115,-9],[115,-6],[115,-4],[116,-2],[116,0],[116,0],[118,7],[120,13],[122,18],[125,22],[125,22],[104,35],[85,52],[69,70],[56,92],[46,116],[38,141],[34,168],[32,197],[32,197],[34,236],[40,273],[50,307],[64,339],[81,368],[101,393],[123,415],[147,433],[173,447],[199,458],[226,464],[254,466],[254,466],[280,464],[303,458],[323,448],[340,434],[353,416],[362,396],[368,374],[370,350],[370,350],[369,330],[365,311],[360,294],[352,279],[342,266],[330,257],[317,252],[303,250],[303,250],[294,251],[286,252],[279,255],[273,259],[267,264],[264,270],[262,276],[261,284],[261,284],[261,288],[262,292],[262,296],[263,300],[264,304],[265,308],[265,311],[266,313],[266,313],[268,320],[270,328],[271,334],[271,341],[271,341],[271,347],[269,353],[267,357],[265,361],[261,364],[257,366],[252,368],[246,368],[246,368],[235,367],[224,363],[213,356],[203,348],[194,336],[185,323],[178,309],[171,292],[166,274],[162,255],[160,236],[159,215],[159,215],[165,164],[184,128],[216,106],[260,99],[260,99],[281,101],[303,106],[325,114],[349,127],[372,142],[396,161],[419,183],[442,209],[442,209],[448,215],[455,220],[462,222],[469,223],[469,223]]],"advance":368},"ğ":{"paths":[[[560,221],[566,220],[572,218],[576,214],[581,209],[584,202],[586,194],[588,186],[588,177],[588,177],[588,166],[586,157],[584,148],[581,141],[577,135],[572,129],[566,123],[559,118],[559,118],[519,91],[485,68],[456,48],[433,32],[433,32],[369,-11],[360,-56],[351,-99],[341,-139],[331,-178],[320,-214],[308,-248],[296,-279],[283,-309],[270,-336],[244,-379],[215,-412],[184,-436],[150,-450],[113,-455],[113,-455],[89,-453],[67,-447],[47,-437],[30,-423],[16,-407],[6,-387],[0,-365],[-2,-341],[-2,-341],[2,-305],[12,-267],[30,-229],[54,-188],[72,-164],[94,-139],[120,-112],[150,-83],[184,-53],[222,-21],[264,12],[264,12],[270,51],[261,38],[250,27],[239,18],[226,10],[212,3],[198,-1],[185,-4],[171,-5],[171,-5],[142,-2],[115,6],[92,20],[72,40],[56,64],[44,92],[37,123],[35,158],[35,158],[37,197],[44,236],[56,273],[72,310],[92,344],[115,374],[141,401],[171,425],[202,444],[234,457],[267,465],[301,468],[301,468],[311,467],[319,466],[326,463],[331,460],[334,454],[337,448],[340,439],[343,429],[343,429],[353,431],[364,432],[375,433],[387,433],[387,433],[399,433],[408,431],[416,429],[423,426],[427,421],[430,414],[432,406],[433,396],[433,396],[433,390],[433,385],[432,381],[432,377],[432,377],[429,356],[424,322],[416,277],[407,220],[407,220],[405,208],[403,195],[401,181],[399,168],[396,153],[394,138],[391,123],[389,107],[389,107],[420,130],[450,153],[479,174],[508,194],[537,213],[537,213],[543,217],[549,219],[555,221],[560,221],[560,221]],[[207,96],[218,98],[230,103],[240,112],[251,124],[261,140],[269,158],[276,180],[281,204],[281,204],[313,375],[293,373],[274,367],[255,357],[237,344],[220,327],[206,308],[192,287],[181,263],[172,238],[165,212],[161,185],[160,157],[160,157],[161,143],[163,130],[167,120],[173,111],[179,104],[187,100],[197,97],[207,96],[207,96]],[[124,-358],[137,-354],[151,-343],[165,-324],[181,-298],[193,-271],[205,-239],[217,-200],[229,-157],[241,-107],[241,-107],[205,-139],[175,-170],[150,-199],[130,-226],[115,-252],[105,-276],[98,-298],[96,-319],[96,-319],[96,-327],[98,-334],[100,-341],[103,-347],[106,-352],[111,-355],[117,-357],[124,-358],[124,-358]],[[315,532],[285,534],[257,538],[232,546],[208,557],[187,570],[169,586],[153,602],[140,621],[130,641],[123,661],[118,681],[117,701],[117,701],[118,713],[121,724],[126,733],[133,741],[142,748],[151,752],[162,755],[174,756],[174,756],[192,754],[207,746],[218,734],[225,716],[225,716],[232,696],[240,679],[250,664],[262,651],[275,641],[290,634],[306,629],[323,628],[323,628],[342,630],[359,634],[374,642],[387,653],[398,666],[409,681],[420,699],[430,719],[430,719],[440,735],[452,747],[467,754],[483,756],[483,756],[493,755],[502,753],[510,749],[517,744],[522,737],[525,729],[527,719],[528,709],[528,709],[526,689],[522,670],[514,649],[503,629],[488,609],[471,591],[451,575],[429,560],[403,548],[376,539],[346,534],[315,532],[315,532]]],"advance":479},"ı":{"paths":[[[171,-5],[141,-2],[115,7],[93,21],[77,41],[64,66],[54,95],[49,127],[47,163],[47,163],[48,187],[50,214],[53,245],[59,279],[65,313],[72,347],[79,379],[88,410],[88,410],[93,425],[99,437],[105,447],[112,454],[121,459],[132,463],[145,465],[160,466],[160,466],[182,464],[198,458],[208,447],[211,432],[211,432],[210,415],[206,391],[200,357],[192,316],[192,316],[182,265],[174,224],[170,191],[168,167],[168,167],[169,153],[170,141],[173,130],[176,121],[181,114],[187,109],[194,106],[203,105],[203,105],[213,107],[223,111],[235,119],[248,130],[263,144],[280,162],[299,184],[320,209],[320,209],[326,215],[333,220],[340,222],[347,223],[347,223],[353,222],[359,220],[363,216],[368,211],[371,204],[373,197],[375,188],[375,178],[375,178],[374,159],[370,143],[364,128],[356,116],[356,116],[323,79],[291,49],[260,25],[230,8],[200,-2],[171,-5],[171,-5]]],"advance":246},"ö":{"paths":[[[558,307],[564,306],[570,304],[574,300],[578,294],[581,287],[583,279],[585,271],[585,261],[585,261],[583,239],[578,223],[569,211],[556,204],[556,204],[525,195],[493,188],[459,183],[424,180],[424,180],[412,140],[396,104],[375,73],[349,46],[320,23],[289,8],[257,-2],[222,-5],[222,-5],[193,-3],[166,2],[142,11],[120,24],[100,40],[82,58],[67,78],[55,101],[45,126],[39,151],[34,178],[33,205],[33,205],[35,242],[40,277],[49,310],[62,341],[78,369],[97,394],[118,415],[142,434],[168,448],[196,459],[225,465],[255,467],[255,467],[291,464],[324,454],[352,437],[378,415],[398,387],[414,356],[426,322],[432,285],[432,285],[457,287],[484,292],[513,297],[544,305],[544,305],[548,306],[552,307],[555,307],[558,307],[558,307]],[[230,101],[245,103],[260,108],[273,116],[286,127],[296,141],[305,159],[312,179],[317,202],[317,202],[302,213],[290,226],[279,241],[270,257],[262,274],[257,292],[254,310],[253,329],[253,329],[253,337],[254,345],[255,353],[256,361],[256,361],[251,361],[232,359],[214,351],[199,339],[185,323],[173,301],[165,276],[160,247],[158,214],[158,214],[159,188],[163,166],[170,146],[180,130],[191,117],[203,108],[216,103],[230,101],[230,101]],[[164,532],[149,533],[136,536],[124,542],[114,550],[106,559],[101,572],[97,587],[96,604],[96,604],[97,623],[101,640],[108,654],[118,667],[129,676],[143,683],[158,688],[175,689],[175,689],[190,688],[204,685],[215,679],[225,672],[233,662],[239,649],[242,634],[243,617],[243,617],[242,598],[238,581],[231,567],[222,555],[210,545],[196,538],[181,533],[164,532],[164,532]],[[372,532],[357,533],[344,536],[332,542],[322,550],[314,559],[309,572],[305,587],[304,604],[304,604],[305,623],[309,640],[316,654],[326,667],[337,676],[351,683],[366,688],[383,689],[383,689],[398,688],[412,685],[423,679],[433,672],[441,662],[447,649],[450,634],[451,617],[451,617],[450,598],[446,581],[439,567],[430,555],[418,545],[404,538],[389,533],[372,532],[372,532]]],"advance":451},"ş":{"paths":[[[528,223],[534,222],[540,220],[544,216],[549,211],[552,204],[554,197],[556,188],[556,178],[556,178],[555,160],[551,144],[545,129],[537,116],[537,116],[512,87],[488,64],[465,45],[442,32],[417,22],[391,14],[361,9],[329,7],[329,7],[314,-4],[328,-21],[337,-40],[343,-62],[345,-86],[345,-86],[344,-109],[339,-131],[332,-151],[323,-170],[310,-188],[295,-204],[278,-217],[258,-229],[235,-238],[211,-245],[186,-249],[158,-250],[158,-250],[140,-250],[124,-249],[109,-247],[96,-245],[96,-245],[79,-240],[67,-230],[59,-218],[57,-201],[57,-201],[60,-181],[67,-167],[80,-159],[97,-156],[97,-156],[101,-156],[104,-156],[107,-157],[110,-157],[110,-157],[123,-159],[137,-160],[150,-161],[163,-161],[163,-161],[182,-160],[199,-157],[213,-152],[226,-144],[235,-135],[242,-124],[247,-110],[248,-94],[248,-94],[247,-82],[243,-72],[236,-62],[227,-54],[215,-48],[201,-44],[186,-41],[168,-40],[168,-40],[156,-40],[145,-38],[136,-36],[128,-33],[122,-29],[118,-23],[115,-17],[114,-9],[114,-9],[114,-6],[114,-4],[115,-2],[115,0],[115,0],[118,9],[122,17],[126,24],[131,29],[131,29],[129,34],[128,39],[127,45],[127,51],[127,51],[128,64],[132,75],[138,86],[146,96],[157,104],[170,110],[185,114],[202,115],[202,115],[209,115],[216,114],[224,114],[233,113],[241,111],[248,110],[254,110],[259,109],[259,109],[258,122],[256,134],[252,146],[248,158],[242,169],[236,181],[229,192],[221,203],[213,213],[206,223],[198,232],[191,240],[191,240],[176,212],[160,186],[145,163],[130,142],[114,123],[98,104],[81,86],[63,68],[63,68],[54,60],[45,55],[35,51],[25,50],[25,50],[17,51],[11,53],[4,56],[-1,62],[-5,68],[-8,74],[-10,82],[-11,90],[-11,90],[-10,100],[-7,109],[-3,118],[3,127],[3,127],[16,143],[42,176],[64,205],[83,232],[99,255],[99,255],[108,271],[118,289],[128,309],[139,333],[150,357],[162,382],[173,407],[184,433],[184,433],[196,452],[213,466],[236,474],[263,477],[263,477],[276,477],[287,476],[295,474],[302,472],[307,469],[310,466],[312,461],[313,456],[313,456],[313,453],[312,448],[311,443],[309,437],[307,431],[304,424],[301,418],[298,411],[298,411],[290,394],[285,378],[281,363],[280,350],[280,350],[281,342],[283,334],[286,326],[291,317],[296,307],[304,297],[313,285],[323,272],[323,272],[338,252],[351,233],[362,216],[372,201],[379,185],[384,170],[387,153],[388,136],[388,136],[388,131],[388,124],[387,117],[386,108],[386,108],[412,121],[439,143],[469,172],[501,209],[501,209],[507,215],[514,220],[521,222],[528,223],[528,223]]],"advance":427},"ü":{"paths":[[[150,-5],[129,-2],[109,5],[92,18],[77,37],[64,59],[55,83],[50,110],[48,140],[48,140],[49,177],[51,212],[54,245],[58,278],[64,309],[71,342],[80,375],[91,410],[91,410],[97,424],[103,436],[111,445],[119,453],[129,459],[142,463],[158,465],[176,466],[176,466],[186,466],[195,464],[201,462],[207,459],[210,455],[213,450],[214,445],[215,438],[215,438],[214,432],[212,421],[209,405],[204,384],[204,384],[199,366],[195,349],[191,332],[188,317],[188,317],[179,269],[173,230],[169,199],[168,177],[168,177],[168,167],[169,159],[171,153],[173,148],[176,144],[180,141],[184,140],[189,139],[189,139],[197,141],[206,147],[216,156],[227,169],[238,186],[250,207],[262,231],[275,260],[287,292],[300,328],[312,367],[324,410],[324,410],[329,424],[334,436],[341,445],[349,453],[358,459],[369,463],[383,465],[398,466],[398,466],[409,466],[418,465],[425,463],[430,461],[434,457],[437,453],[438,447],[439,440],[439,440],[437,422],[433,393],[425,354],[414,303],[414,303],[402,245],[393,200],[388,166],[386,145],[386,145],[387,136],[388,128],[391,121],[394,116],[398,111],[403,108],[409,106],[415,105],[415,105],[425,107],[437,111],[449,119],[463,130],[477,144],[495,162],[514,183],[536,209],[536,209],[542,215],[549,220],[556,222],[563,223],[563,223],[569,222],[575,220],[579,216],[584,211],[587,204],[589,197],[591,188],[591,178],[591,178],[590,159],[586,143],[580,128],[572,116],[572,116],[550,91],[527,68],[504,47],[480,29],[454,14],[427,4],[398,-3],[367,-5],[367,-5],[345,-3],[325,4],[309,16],[297,32],[287,52],[280,77],[275,104],[274,136],[274,136],[264,104],[253,76],[239,52],[223,32],[206,16],[188,4],[169,-3],[150,-5],[150,-5]],[[196,532],[181,533],[168,536],[156,542],[146,550],[138,559],[133,572],[129,587],[128,604],[128,604],[129,623],[133,640],[140,654],[150,667],[161,676],[175,683],[190,688],[207,689],[207,689],[222,688],[236,685],[247,679],[257,672],[265,662],[271,649],[274,634],[275,617],[275,617],[274,598],[270,581],[263,567],[254,555],[242,545],[228,538],[213,533],[196,532],[196,532]],[[404,532],[389,533],[376,536],[364,542],[354,550],[346,559],[341,572],[337,587],[336,604],[336,604],[337,623],[341,640],[348,654],[358,667],[369,676],[383,683],[398,688],[415,689],[415,689],[430,688],[444,685],[455,679],[465,672],[473,662],[479,649],[482,634],[483,617],[483,617],[482,598],[478,581],[471,567],[462,555],[450,545],[436,538],[421,533],[404,532],[404,532]]],"advance":462},"â":{"paths":[[[171,-5],[142,-2],[115,6],[92,20],[72,40],[56,64],[44,92],[37,123],[35,158],[35,158],[37,197],[44,236],[56,273],[72,310],[92,344],[115,374],[141,401],[171,425],[202,444],[234,457],[267,465],[301,468],[301,468],[311,467],[319,466],[326,463],[331,460],[334,454],[337,448],[340,439],[343,429],[343,429],[354,431],[365,432],[376,433],[387,433],[387,433],[408,431],[424,424],[433,413],[436,398],[436,398],[435,384],[432,363],[428,334],[421,298],[421,298],[411,245],[404,201],[399,165],[398,138],[398,138],[398,131],[400,125],[402,119],[406,114],[410,110],[414,107],[419,106],[425,105],[425,105],[435,107],[446,111],[458,119],[471,130],[486,144],[503,162],[522,183],[544,209],[544,209],[550,215],[557,220],[564,222],[571,223],[571,223],[577,222],[583,220],[587,216],[592,211],[595,204],[597,197],[599,188],[599,178],[599,178],[598,159],[594,143],[588,128],[580,116],[580,116],[559,92],[538,69],[516,49],[493,30],[470,15],[448,4],[426,-3],[404,-5],[404,-5],[388,-4],[372,1],[358,8],[344,18],[331,30],[319,44],[310,61],[302,79],[302,79],[274,42],[243,16],[209,0],[171,-5],[171,-5]],[[207,96],[218,98],[229,103],[239,111],[249,122],[258,136],[266,152],[273,171],[278,191],[278,191],[315,375],[294,373],[275,367],[256,357],[238,344],[221,327],[206,308],[192,287],[181,263],[172,238],[165,212],[161,185],[160,157],[160,157],[161,143],[163,130],[167,120],[173,111],[179,104],[187,100],[197,97],[207,96],[207,96]],[[420,531],[409,532],[399,534],[391,537],[383,543],[377,549],[372,559],[368,571],[365,585],[365,585],[342,762],[255,585],[247,571],[240,559],[231,550],[223,543],[214,538],[205,535],[195,533],[185,532],[185,532],[175,533],[166,534],[158,537],[152,542],[146,547],[142,553],[140,561],[139,569],[139,569],[140,578],[142,587],[145,596],[150,605],[150,605],[262,798],[271,813],[281,825],[292,836],[303,845],[314,851],[327,856],[341,859],[356,860],[356,860],[370,859],[383,856],[394,850],[403,842],[411,832],[418,819],[424,803],[429,785],[429,785],[473,605],[474,599],[475,594],[476,588],[476,583],[476,583],[475,571],[472,561],[467,552],[460,545],[451,539],[441,534],[431,532],[420,531],[420,531]]],"advance":470},"î":{"paths":[[[171,-5],[141,-2],[115,7],[93,21],[77,41],[64,66],[54,95],[49,127],[47,163],[47,163],[48,187],[50,214],[53,245],[59,279],[65,313],[72,347],[79,379],[88,410],[88,410],[93,425],[99,437],[105,447],[112,454],[121,459],[132,463],[145,465],[160,466],[160,466],[182,464],[198,458],[208,447],[211,432],[211,432],[210,415],[206,391],[200,357],[192,316],[192,316],[182,265],[174,224],[170,191],[168,167],[168,167],[169,153],[170,141],[173,130],[176,121],[181,114],[187,109],[194,106],[203,105],[203,105],[213,107],[223,111],[235,119],[248,130],[263,144],[280,162],[299,184],[320,209],[320,209],[326,215],[333,220],[340,222],[347,223],[347,223],[353,222],[359,220],[363,216],[368,211],[371,204],[373,197],[375,188],[375,178],[375,178],[374,159],[370,143],[364,128],[356,116],[356,116],[323,79],[291,49],[260,25],[230,8],[200,-2],[171,-5],[171,-5]],[[279,531],[268,532],[258,534],[250,537],[242,543],[236,549],[231,559],[227,571],[224,585],[224,585],[201,762],[114,585],[106,571],[99,559],[90,550],[82,543],[73,538],[64,535],[54,533],[44,532],[44,532],[34,533],[25,534],[17,537],[11,542],[5,547],[1,553],[-1,561],[-2,569],[-2,569],[-1,578],[1,587],[4,596],[9,605],[9,605],[121,798],[130,813],[140,825],[151,836],[162,845],[173,851],[186,856],[200,859],[215,860],[215,860],[229,859],[242,856],[253,850],[262,842],[270,832],[277,819],[283,803],[288,785],[288,785],[332,605],[333,599],[334,594],[335,588],[335,583],[335,583],[334,571],[331,561],[326,552],[319,545],[310,539],[300,534],[290,532],[279,531],[279,531]]],"advance":246},"û":{"paths":[[[150,-5],[129,-2],[109,5],[92,18],[77,37],[64,59],[55,83],[50,110],[48,140],[48,140],[49,177],[51,212],[54,245],[58,278],[64,309],[71,342],[80,375],[91,410],[91,410],[97,424],[103,436],[111,445],[119,453],[129,459],[142,463],[158,465],[176,466],[176,466],[186,466],[195,464],[201,462],[207,459],[210,455],[213,450],[214,445],[215,438],[215,438],[214,432],[212,421],[209,405],[204,384],[204,384],[199,366],[195,349],[191,332],[188,317],[188,317],[179,269],[173,230],[169,199],[168,177],[168,177],[168,167],[169,159],[171,153],[173,148],[176,144],[180,141],[184,140],[189,139],[189,139],[197,141],[206,147],[216,156],[227,169],[238,186],[250,207],[262,231],[275,260],[287,292],[300,328],[312,367],[324,410],[324,410],[329,424],[334,436],[341,445],[349,453],[358,459],[369,463],[383,465],[398,466],[398,466],[409,466],[418,465],[425,463],[430,461],[434,457],[437,453],[438,447],[439,440],[439,440],[437,422],[433,393],[425,354],[414,303],[414,303],[402,245],[393,200],[388,166],[386,145],[386,145],[387,136],[388,128],[391,121],[394,116],[398,111],[403,108],[409,106],[415,105],[415,105],[425,107],[437,111],[449,119],[463,130],[477,144],[495,162],[514,183],[536,209],[536,209],[542,215],[549,220],[556,222],[563,223],[563,223],[569,222],[575,220],[579,216],[584,211],[587,204],[589,197],[591,188],[591,178],[591,178],[590,159],[586,143],[580,128],[572,116],[572,116],[550,91],[527,68],[504,47],[480,29],[454,14],[427,4],[398,-3],[367,-5],[367,-5],[345,-3],[325,4],[309,16],[297,32],[287,52],[280,77],[275,104],[274,136],[274,136],[264,104],[253,76],[239,52],[223,32],[206,16],[188,4],[169,-3],[150,-5],[150,-5]],[[406,531],[395,532],[385,534],[377,537],[369,543],[363,549],[358,559],[354,571],[351,585],[351,585],[328,762],[241,585],[233,571],[226,559],[217,550],[209,543],[200,538],[191,535],[181,533],[171,532],[171,532],[161,533],[152,534],[144,537],[138,542],[132,547],[128,553],[126,561],[125,569],[125,569],[126,578],[128,587],[131,596],[136,605],[136,605],[248,798],[257,813],[267,825],[278,836],[289,845],[300,851],[313,856],[327,859],[342,860],[342,860],[356,859],[369,856],[380,850],[389,842],[397,832],[404,819],[410,803],[415,785],[415,785],[459,605],[460,599],[461,594],[462,588],[462,583],[462,583],[461,571],[458,561],[453,552],[446,545],[437,539],[427,534],[417,532],[406,531],[406,531]]],"advance":462}},"initials":{"A":{"paths":[[[270,0],[16,0],[16,92],[66,100],[286,711],[450,711],[669,100],[719,92],[719,0],[466,0],[466,92],[514,101],[487,189],[248,189],[222,101],[270,92],[270,0]],[[358,530],[283,301],[452,301],[376,532],[369,555],[366,555],[358,530]]],"advance":735},"B":{"paths":[[[377,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[342,711],[392,709],[437,703],[477,693],[513,680],[545,662],[576,634],[599,601],[613,561],[617,516],[617,516],[616,491],[611,468],[603,447],[592,427],[578,408],[561,392],[540,378],[517,367],[517,367],[538,362],[556,354],[573,346],[588,335],[601,323],[612,310],[621,295],[629,280],[635,263],[639,246],[641,228],[642,209],[642,209],[639,170],[631,135],[617,103],[598,76],[574,53],[544,34],[510,19],[470,8],[426,2],[377,0],[377,0]],[[255,309],[255,119],[377,119],[403,121],[425,125],[443,132],[459,142],[471,155],[480,170],[485,188],[487,209],[487,209],[485,232],[481,252],[473,270],[463,284],[449,295],[432,303],[411,307],[387,309],[387,309],[255,309]],[[255,591],[255,415],[341,415],[369,416],[393,420],[414,427],[431,436],[444,448],[453,463],[459,480],[461,500],[461,500],[459,522],[454,541],[444,557],[431,569],[415,579],[394,586],[370,590],[342,591],[342,591],[255,591]]],"advance":660},"C":{"paths":[[[367,-10],[367,-10],[327,-9],[289,-3],[253,5],[219,17],[187,32],[157,50],[130,72],[105,96],[84,123],[65,153],[49,186],[37,221],[28,258],[23,299],[21,341],[21,341],[21,369],[23,409],[28,448],[36,484],[48,519],[63,552],[80,582],[101,610],[124,634],[150,657],[179,676],[211,692],[245,705],[281,714],[319,719],[360,721],[360,721],[396,720],[431,716],[465,710],[498,701],[530,690],[560,675],[589,657],[617,636],[617,636],[617,459],[502,459],[486,565],[478,571],[469,576],[460,581],[451,585],[442,589],[432,592],[422,595],[411,598],[400,600],[389,601],[377,602],[365,602],[365,602],[337,600],[311,595],[287,586],[265,574],[245,559],[228,540],[213,519],[200,495],[190,467],[183,438],[179,405],[177,370],[177,370],[177,341],[179,307],[183,275],[191,246],[201,219],[214,194],[230,172],[248,153],[268,137],[291,125],[315,116],[341,110],[369,108],[369,108],[384,109],[399,110],[415,112],[430,115],[445,119],[459,123],[473,127],[486,132],[486,132],[502,232],[617,232],[617,59],[595,45],[570,32],[542,21],[511,10],[479,1],[444,-5],[406,-9],[367,-10]]],"advance":649},"D":{"paths":[[[347,0],[23,0],[23,92],[99,109],[99,601],[23,618],[23,711],[346,711],[383,709],[419,704],[452,695],[484,682],[515,666],[543,647],[568,625],[591,600],[612,573],[629,543],[644,510],[656,476],[664,440],[669,401],[671,361],[671,361],[671,349],[669,309],[664,271],[656,235],[645,201],[630,168],[612,138],[592,111],[569,86],[544,64],[516,45],[485,29],[453,16],[420,7],[384,2],[347,0],[347,0]],[[255,592],[255,119],[338,119],[366,120],[391,126],[414,135],[434,148],[453,164],[469,183],[482,205],[493,229],[502,256],[509,285],[512,316],[514,349],[514,349],[514,362],[512,395],[509,426],[502,455],[493,482],[482,506],[469,528],[453,547],[434,563],[414,575],[391,585],[366,590],[338,592],[338,592],[255,592]]],"advance":707},"E":{"paths":[[[592,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[583,711],[583,513],[464,513],[459,591],[255,591],[255,428],[489,428],[489,307],[255,307],[255,120],[469,120],[475,201],[592,201],[592,0]]],"advance":639},"F":{"paths":[[[330,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[599,711],[599,509],[480,509],[475,591],[255,591],[255,410],[500,410],[500,290],[255,290],[255,107],[330,92],[330,0]]],"advance":619},"G":{"paths":[[[357,-10],[357,-10],[315,-9],[276,-3],[239,5],[205,18],[174,33],[138,57],[107,85],[80,117],[58,154],[44,186],[33,220],[25,256],[20,293],[19,333],[19,333],[19,361],[20,403],[25,442],[33,480],[44,515],[58,549],[75,580],[95,608],[118,633],[143,656],[171,675],[202,692],[235,705],[270,714],[308,719],[348,721],[348,721],[385,720],[421,716],[457,709],[492,700],[526,688],[558,672],[588,654],[615,633],[615,633],[615,472],[502,472],[479,564],[469,572],[458,580],[444,586],[430,592],[414,596],[396,600],[378,602],[358,603],[358,603],[330,601],[304,595],[280,585],[258,572],[239,555],[222,536],[207,513],[195,488],[186,459],[179,429],[175,397],[173,362],[173,362],[173,333],[175,300],[179,269],[186,240],[195,214],[208,190],[222,169],[240,151],[259,136],[281,124],[306,115],[333,110],[363,108],[363,108],[380,108],[396,110],[412,112],[428,115],[443,118],[456,122],[468,126],[478,131],[478,131],[478,238],[387,247],[387,355],[634,355],[634,64],[607,47],[578,33],[547,20],[513,9],[477,1],[439,-5],[399,-9],[357,-10]]],"advance":674},"H":{"paths":[[[330,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[330,711],[330,618],[255,603],[255,410],[530,410],[530,603],[455,618],[455,711],[761,711],[761,618],[686,603],[686,107],[761,92],[761,0],[455,0],[455,92],[530,107],[530,290],[255,290],[255,107],[330,92],[330,0]]],"advance":784},"I":{"paths":[[[329,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[329,711],[329,618],[254,603],[254,107],[329,92],[329,0]]],"advance":353},"J":{"paths":[[[277,-10],[277,-10],[239,-9],[204,-4],[171,4],[140,16],[113,30],[88,48],[67,70],[49,94],[34,123],[24,155],[17,190],[13,229],[13,229],[14,232],[160,232],[164,200],[170,174],[179,153],[191,137],[205,126],[221,118],[239,113],[259,111],[259,111],[272,112],[284,114],[295,118],[306,123],[317,129],[326,137],[334,146],[341,157],[347,170],[351,184],[353,200],[354,217],[354,217],[354,603],[258,618],[258,711],[584,711],[584,618],[509,603],[509,217],[508,183],[503,152],[494,123],[482,96],[467,72],[449,51],[428,33],[403,17],[376,5],[346,-3],[313,-9],[277,-10]]],"advance":591},"K":{"paths":[[[325,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[325,711],[325,618],[255,603],[255,375],[489,611],[490,612],[415,618],[415,711],[726,711],[726,618],[659,604],[457,403],[680,104],[751,92],[751,0],[430,0],[430,92],[499,98],[499,98],[353,299],[255,202],[255,107],[325,92],[325,0]]],"advance":761},"L":{"paths":[[[565,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[342,711],[342,618],[255,603],[255,120],[440,120],[446,222],[565,222],[565,0]]],"advance":584},"M":{"paths":[[[328,0],[21,0],[21,92],[96,107],[96,603],[21,618],[21,711],[332,711],[515,229],[518,229],[696,711],[1004,711],[1004,618],[929,603],[929,107],[1004,92],[1004,0],[698,0],[698,92],[776,107],[776,223],[779,550],[776,551],[569,5],[449,5],[238,545],[234,545],[245,242],[245,107],[328,92],[328,0]]],"advance":1021},"N":{"paths":[[[330,0],[23,0],[23,92],[98,107],[98,603],[23,618],[23,711],[257,711],[555,236],[558,236],[558,603],[465,618],[465,711],[771,711],[771,618],[697,603],[697,0],[544,0],[240,468],[237,468],[237,107],[330,92],[330,0]]],"advance":785},"O":{"paths":[[[360,-10],[360,-10],[324,-9],[290,-4],[258,5],[227,17],[198,31],[171,49],[146,69],[123,92],[102,118],[84,145],[68,175],[55,207],[45,240],[37,275],[33,312],[31,350],[31,350],[31,361],[33,399],[37,436],[45,470],[55,504],[68,536],[84,565],[102,593],[122,618],[145,641],[170,662],[197,679],[226,694],[257,706],[290,714],[324,719],[359,721],[359,721],[395,719],[429,714],[461,706],[492,694],[521,679],[549,662],[574,641],[598,618],[619,593],[637,565],[654,536],[667,504],[678,470],[685,436],[690,399],[691,361],[691,361],[691,350],[690,312],[685,275],[678,240],[667,207],[654,175],[638,145],[619,118],[598,92],[575,69],[549,49],[522,31],[493,17],[462,5],[429,-4],[395,-9],[360,-10]],[[360,109],[360,109],[387,111],[413,117],[436,126],[456,140],[475,156],[491,176],[504,198],[516,224],[524,252],[531,282],[534,315],[536,350],[536,350],[536,362],[534,397],[531,429],[524,459],[515,487],[504,512],[490,535],[474,554],[456,571],[435,584],[412,594],[387,599],[359,601],[359,601],[331,599],[306,594],[283,584],[263,571],[245,555],[229,535],[217,513],[206,488],[198,460],[192,430],[189,397],[188,362],[188,362],[188,350],[189,315],[192,282],[198,252],[206,224],[217,198],[230,175],[245,156],[263,139],[284,126],[307,117],[332,111],[360,109]]],"advance":720},"P":{"paths":[[[330,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[365,711],[406,709],[443,704],[478,695],[510,682],[538,666],[563,647],[585,625],[603,601],[617,574],[628,544],[634,513],[636,479],[636,479],[634,446],[628,415],[617,386],[603,359],[585,334],[563,313],[538,294],[510,278],[478,266],[443,257],[406,251],[365,250],[365,250],[255,250],[255,107],[330,92],[330,0]],[[255,591],[255,370],[365,370],[392,372],[415,377],[435,387],[451,400],[463,417],[472,435],[478,456],[479,479],[479,479],[478,502],[472,523],[463,543],[451,560],[435,573],[415,583],[392,589],[365,591],[365,591],[255,591]]],"advance":651},"Q":{"paths":[[[714,-36],[640,-142],[430,-4],[421,-5],[413,-6],[404,-7],[396,-8],[387,-9],[378,-10],[370,-10],[361,-10],[361,-10],[326,-9],[292,-4],[259,5],[228,17],[199,31],[172,49],[147,69],[124,92],[103,117],[85,145],[69,175],[56,206],[46,240],[38,275],[34,312],[32,350],[32,350],[32,361],[34,399],[38,436],[46,471],[56,504],[69,536],[85,566],[103,593],[124,619],[147,642],[172,662],[199,680],[228,694],[259,706],[291,714],[325,720],[361,721],[361,721],[396,720],[430,714],[463,706],[494,694],[523,680],[550,662],[576,642],[599,619],[620,593],[639,566],[655,536],[668,504],[679,471],[687,436],[691,399],[693,361],[693,361],[693,350],[691,314],[687,279],[680,246],[669,213],[656,182],[637,146],[614,113],[589,83],[561,57],[561,57],[714,-36]],[[361,109],[361,109],[389,111],[415,117],[438,126],[458,140],[477,156],[493,176],[506,198],[517,224],[526,252],[532,282],[536,315],[537,350],[537,350],[537,362],[536,397],[532,429],[526,459],[517,487],[506,512],[492,535],[476,554],[457,571],[437,584],[414,594],[388,599],[361,601],[361,601],[333,599],[307,594],[284,584],[264,571],[246,555],[230,535],[218,513],[207,488],[199,460],[193,430],[190,397],[188,362],[188,362],[188,350],[190,315],[193,282],[199,252],[208,224],[218,198],[231,175],[247,156],[265,139],[286,126],[308,117],[334,111],[361,109]]],"advance":718},"R":{"paths":[[[330,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[367,711],[407,710],[444,705],[478,697],[510,685],[538,671],[563,654],[585,633],[603,611],[617,585],[627,557],[633,527],[635,495],[635,495],[633,465],[627,435],[617,408],[603,381],[603,381],[586,358],[567,338],[545,319],[521,303],[521,303],[603,107],[667,92],[667,0],[478,0],[378,269],[255,270],[255,107],[330,92],[330,0]],[[255,591],[255,390],[366,390],[393,392],[416,396],[435,404],[451,415],[464,429],[473,445],[478,464],[480,486],[480,486],[478,509],[473,529],[464,547],[451,563],[435,575],[415,584],[393,590],[367,591],[367,591],[255,591]]],"advance":691},"S":{"paths":[[[324,-10],[324,-10],[284,-9],[245,-6],[209,-1],[175,7],[142,17],[110,31],[77,48],[45,68],[45,68],[45,247],[166,247],[181,148],[191,140],[204,132],[220,125],[238,119],[258,114],[279,110],[301,108],[324,107],[324,107],[341,108],[357,109],[371,112],[384,116],[395,122],[405,128],[414,135],[421,144],[426,153],[430,163],[433,174],[434,186],[434,186],[433,197],[431,208],[427,218],[422,228],[415,237],[407,245],[397,254],[384,262],[370,270],[353,277],[334,285],[313,292],[313,292],[271,306],[233,320],[199,335],[168,349],[142,365],[119,382],[99,401],[83,421],[71,442],[62,467],[57,493],[55,522],[55,522],[57,550],[63,577],[74,601],[88,624],[106,645],[127,664],[151,680],[179,694],[209,705],[241,713],[275,718],[312,720],[312,720],[353,720],[391,717],[427,711],[461,702],[492,691],[522,678],[549,662],[574,645],[574,645],[574,479],[458,479],[438,575],[429,580],[418,585],[405,589],[390,593],[374,597],[357,599],[340,601],[321,601],[321,601],[306,601],[291,599],[277,596],[264,592],[253,587],[242,581],[233,574],[225,565],[219,556],[215,545],[212,534],[211,521],[211,521],[212,511],[214,502],[218,492],[223,484],[230,476],[240,468],[251,460],[265,452],[281,444],[301,436],[323,427],[348,418],[348,418],[393,404],[434,387],[470,370],[502,351],[529,330],[556,301],[575,267],[586,229],[590,187],[590,187],[588,157],[582,129],[572,104],[557,81],[538,60],[517,42],[492,26],[463,13],[432,3],[398,-4],[362,-9],[324,-10]]],"advance":615},"T":{"paths":[[[491,0],[184,0],[184,92],[259,107],[259,590],[139,590],[133,509],[15,509],[15,711],[662,711],[662,509],[542,509],[537,590],[416,590],[416,107],[491,92],[491,0]]],"advance":676},"U":{"paths":[[[382,-10],[382,-10],[339,-8],[299,-3],[262,6],[228,19],[197,35],[169,55],[145,78],[125,105],[110,134],[98,167],[92,203],[89,242],[89,242],[89,603],[15,618],[15,711],[320,711],[320,618],[246,603],[246,242],[247,221],[250,201],[255,183],[262,167],[271,154],[281,141],[294,131],[308,123],[324,117],[342,112],[361,109],[381,108],[381,108],[402,109],[422,112],[440,117],[456,123],[471,131],[483,141],[494,154],[503,167],[510,183],[515,201],[518,221],[519,242],[519,242],[519,603],[444,618],[444,711],[750,711],[750,618],[675,603],[675,242],[673,204],[666,168],[654,135],[638,105],[618,79],[594,56],[566,36],[535,19],[501,6],[464,-3],[424,-8],[382,-10]]],"advance":764},"V":{"paths":[[[468,0],[303,0],[78,610],[12,618],[12,711],[312,711],[312,618],[249,608],[382,198],[391,165],[394,165],[402,197],[534,608],[459,618],[459,711],[742,711],[742,618],[675,610],[468,0]]],"advance":753},"W":{"paths":[[[396,0],[252,0],[88,611],[11,618],[11,711],[314,711],[314,618],[236,607],[316,274],[330,219],[333,219],[348,274],[488,711],[599,711],[745,259],[759,214],[762,214],[774,259],[858,607],[777,618],[777,711],[1074,711],[1074,618],[1002,611],[833,0],[693,0],[564,393],[548,448],[545,448],[526,391],[396,0]]],"advance":1085},"X":{"paths":[[[298,0],[11,0],[11,92],[74,104],[269,350],[83,605],[27,618],[27,711],[319,711],[319,618],[251,612],[363,455],[477,612],[411,618],[411,711],[697,711],[697,618],[635,605],[456,366],[657,105],[726,92],[726,0],[427,0],[427,92],[486,98],[364,264],[240,98],[298,92],[298,0]]],"advance":737},"Y":{"paths":[[[524,0],[218,0],[218,92],[293,107],[293,239],[84,608],[13,618],[13,711],[309,711],[309,618],[257,610],[365,398],[376,375],[380,375],[392,397],[515,610],[438,618],[438,711],[728,711],[728,618],[655,608],[449,251],[449,107],[524,92],[524,0]]],"advance":743},"Z":{"paths":[[[577,0],[34,0],[34,100],[374,591],[175,591],[163,500],[45,500],[52,711],[568,711],[568,614],[227,120],[458,120],[471,208],[588,208],[577,0]]],"advance":603},"Ç":{"paths":[[[291,-228],[291,-228],[287,-143],[300,-142],[312,-140],[322,-137],[331,-134],[338,-128],[343,-122],[346,-115],[347,-106],[347,-106],[346,-96],[343,-89],[338,-82],[330,-77],[320,-74],[308,-71],[294,-69],[278,-68],[278,-68],[291,-4],[263,2],[237,10],[211,20],[187,32],[187,32],[157,50],[130,72],[105,96],[84,123],[65,153],[49,186],[37,221],[28,258],[23,299],[21,341],[21,341],[21,369],[23,409],[28,448],[36,484],[48,519],[63,552],[80,582],[101,610],[124,634],[150,657],[179,676],[211,692],[245,705],[281,714],[319,719],[360,721],[360,721],[396,720],[431,716],[465,710],[498,701],[530,690],[560,675],[589,657],[617,636],[617,636],[617,459],[502,459],[486,565],[478,571],[469,576],[460,581],[451,585],[442,589],[432,592],[422,595],[411,598],[400,600],[389,601],[377,602],[365,602],[365,602],[337,600],[311,595],[287,586],[265,574],[245,559],[228,540],[213,519],[200,495],[190,467],[183,438],[179,405],[177,370],[177,370],[177,341],[179,307],[183,275],[191,246],[201,219],[214,194],[230,172],[248,153],[268,137],[291,125],[315,116],[341,110],[369,108],[369,108],[384,109],[399,110],[415,112],[430,115],[445,119],[459,123],[473,127],[486,132],[486,132],[502,232],[617,232],[617,59],[595,45],[570,32],[542,21],[512,10],[512,10],[487,3],[462,-2],[435,-6],[407,-9],[407,-9],[404,-27],[420,-30],[434,-36],[447,-43],[459,-52],[468,-62],[475,-75],[480,-91],[481,-108],[481,-108],[478,-134],[469,-157],[453,-177],[431,-195],[404,-209],[371,-219],[334,-226],[291,-228]]],"advance":649},"Ğ":{"paths":[[[357,-10],[357,-10],[315,-9],[276,-3],[239,5],[205,18],[174,33],[138,57],[107,85],[80,117],[58,154],[44,186],[33,220],[25,256],[20,293],[19,333],[19,333],[19,361],[20,403],[25,442],[33,480],[44,515],[58,549],[75,580],[95,608],[118,633],[143,656],[171,675],[202,692],[235,705],[270,714],[308,719],[348,721],[348,721],[385,720],[421,716],[457,709],[492,700],[526,688],[558,672],[588,654],[615,633],[615,633],[615,472],[502,472],[479,564],[469,572],[458,580],[444,586],[430,592],[414,596],[396,600],[378,602],[358,603],[358,603],[330,601],[304,595],[280,585],[258,572],[239,555],[222,536],[207,513],[195,488],[186,459],[179,429],[175,397],[173,362],[173,362],[173,333],[175,300],[179,269],[186,240],[195,214],[208,190],[222,169],[240,151],[259,136],[281,124],[306,115],[333,110],[363,108],[363,108],[380,108],[396,110],[412,112],[428,115],[443,118],[456,122],[468,126],[478,131],[478,131],[478,238],[387,247],[387,355],[634,355],[634,64],[607,47],[578,33],[547,20],[513,9],[477,1],[439,-5],[399,-9],[357,-10]],[[337,751],[337,751],[299,754],[265,761],[234,774],[208,792],[187,813],[172,837],[164,864],[163,895],[163,895],[164,897],[267,897],[268,885],[271,873],[277,863],[284,854],[294,846],[306,840],[320,837],[337,836],[337,836],[354,837],[368,840],[380,846],[390,853],[397,862],[402,873],[405,884],[406,897],[406,897],[511,897],[512,895],[509,864],[501,837],[486,813],[466,792],[440,774],[410,761],[376,754],[337,751]]],"advance":674},"İ":{"paths":[[[329,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[329,711],[329,618],[254,603],[254,107],[329,92],[329,0]],[[257,770],[96,770],[96,897],[257,897],[257,770]]],"advance":353},"Ö":{"paths":[[[360,-10],[360,-10],[324,-9],[290,-4],[258,5],[227,17],[198,31],[171,49],[146,69],[123,92],[102,118],[84,145],[68,175],[55,207],[45,240],[37,275],[33,312],[31,350],[31,350],[31,361],[33,399],[37,436],[45,470],[55,504],[68,536],[84,565],[102,593],[122,618],[145,641],[170,662],[197,679],[226,694],[257,706],[290,714],[324,719],[359,721],[359,721],[395,719],[429,714],[461,706],[492,694],[521,679],[549,662],[574,641],[598,618],[619,593],[637,565],[654,536],[667,504],[678,470],[685,436],[690,399],[691,361],[691,361],[691,350],[690,312],[685,275],[678,240],[667,207],[654,175],[638,145],[619,118],[598,92],[575,69],[549,49],[522,31],[493,17],[462,5],[429,-4],[395,-9],[360,-10]],[[360,109],[360,109],[387,111],[413,117],[436,126],[456,140],[475,156],[491,176],[504,198],[516,224],[524,252],[531,282],[534,315],[536,350],[536,350],[536,362],[534,397],[531,429],[524,459],[515,487],[504,512],[490,535],[474,554],[456,571],[435,584],[412,594],[387,599],[359,601],[359,601],[331,599],[306,594],[283,584],[263,571],[245,555],[229,535],[217,513],[206,488],[198,460],[192,430],[189,397],[188,362],[188,362],[188,350],[189,315],[192,282],[198,252],[206,224],[217,198],[230,175],[245,156],[263,139],[284,126],[307,117],[332,111],[360,109]],[[546,770],[398,770],[398,897],[546,897],[546,770]],[[322,770],[174,770],[174,897],[322,897],[322,770]]],"advance":720},"Ş":{"paths":[[[246,-228],[246,-228],[243,-143],[256,-142],[268,-140],[278,-137],[287,-134],[294,-128],[299,-122],[302,-115],[303,-106],[303,-106],[302,-96],[298,-89],[293,-82],[286,-77],[276,-74],[264,-71],[250,-69],[233,-68],[233,-68],[246,-6],[228,-4],[210,-1],[192,3],[175,7],[175,7],[142,17],[110,31],[77,48],[45,68],[45,68],[45,247],[166,247],[181,148],[191,140],[204,132],[220,125],[238,119],[258,114],[279,110],[301,108],[324,107],[324,107],[341,108],[357,109],[371,112],[384,116],[395,122],[405,128],[414,135],[421,144],[426,153],[430,163],[433,174],[434,186],[434,186],[433,197],[431,208],[427,218],[422,228],[415,237],[407,245],[397,254],[384,262],[370,270],[353,277],[334,285],[313,292],[313,292],[271,306],[233,320],[199,335],[168,349],[142,365],[119,382],[99,401],[83,421],[71,442],[62,467],[57,493],[55,522],[55,522],[57,550],[63,577],[74,601],[88,624],[106,645],[127,664],[151,680],[179,694],[209,705],[241,713],[275,718],[312,720],[312,720],[353,720],[391,717],[427,711],[461,702],[492,691],[522,678],[549,662],[574,645],[574,645],[574,479],[458,479],[438,575],[429,580],[418,585],[405,589],[390,593],[374,597],[357,599],[340,601],[321,601],[321,601],[306,601],[291,599],[277,596],[264,592],[253,587],[242,581],[233,574],[225,565],[219,556],[215,545],[212,534],[211,521],[211,521],[212,511],[214,502],[218,492],[223,484],[230,476],[240,468],[251,460],[265,452],[281,444],[301,436],[323,427],[348,418],[348,418],[393,404],[434,387],[470,370],[502,351],[529,330],[556,301],[575,267],[586,229],[590,187],[590,187],[588,157],[582,129],[572,104],[557,81],[538,60],[517,42],[492,26],[463,13],[463,13],[440,5],[416,-1],[390,-6],[362,-9],[362,-9],[359,-27],[375,-30],[389,-36],[403,-43],[414,-52],[424,-62],[431,-75],[435,-91],[437,-108],[437,-108],[433,-134],[424,-157],[409,-177],[387,-195],[360,-209],[327,-219],[289,-226],[246,-228]]],"advance":615},"Ü":{"paths":[[[382,-10],[382,-10],[339,-8],[299,-3],[262,6],[228,19],[197,35],[169,55],[145,78],[125,105],[110,134],[98,167],[92,203],[89,242],[89,242],[89,603],[15,618],[15,711],[320,711],[320,618],[246,603],[246,242],[247,221],[250,201],[255,183],[262,167],[271,154],[281,141],[294,131],[308,123],[324,117],[342,112],[361,109],[381,108],[381,108],[402,109],[422,112],[440,117],[456,123],[471,131],[483,141],[494,154],[503,167],[510,183],[515,201],[518,221],[519,242],[519,242],[519,603],[444,618],[444,711],[750,711],[750,618],[675,603],[675,242],[673,204],[666,168],[654,135],[638,105],[618,79],[594,56],[566,36],[535,19],[501,6],[464,-3],[424,-8],[382,-10]],[[568,770],[420,770],[420,897],[568,897],[568,770]],[[344,770],[196,770],[196,897],[344,897],[344,770]]],"advance":764},"Â":{"paths":[[[270,0],[16,0],[16,92],[66,100],[286,711],[450,711],[669,100],[719,92],[719,0],[466,0],[466,92],[514,101],[487,189],[248,189],[222,101],[270,92],[270,0]],[[358,530],[283,301],[452,301],[376,532],[369,555],[366,555],[358,530]],[[303,765],[184,765],[184,778],[309,897],[429,897],[553,776],[553,765],[432,765],[368,835],[303,765]]],"advance":735},"Î":{"paths":[[[329,0],[23,0],[23,92],[99,107],[99,603],[23,618],[23,711],[329,711],[329,618],[254,603],[254,107],[329,92],[329,0]],[[111,765],[-8,765],[-8,778],[118,897],[237,897],[361,776],[361,765],[240,765],[177,835],[111,765]]],"advance":353},"Û":{"paths":[[[382,-10],[382,-10],[339,-8],[299,-3],[262,6],[228,19],[197,35],[169,55],[145,78],[125,105],[110,134],[98,167],[92,203],[89,242],[89,242],[89,603],[15,618],[15,711],[320,711],[320,618],[246,603],[246,242],[247,221],[250,201],[255,183],[262,167],[271,154],[281,141],[294,131],[308,123],[324,117],[342,112],[361,109],[381,108],[381,108],[402,109],[422,112],[440,117],[456,123],[471,131],[483,141],[494,154],[503,167],[510,183],[515,201],[518,221],[519,242],[519,242],[519,603],[444,618],[444,711],[750,711],[750,618],[675,603],[675,242],[673,204],[666,168],[654,135],[638,105],[618,79],[594,56],[566,36],[535,19],[501,6],[464,-3],[424,-8],[382,-10]],[[316,765],[197,765],[197,778],[323,897],[442,897],[566,776],[566,765],[445,765],[382,835],[316,765]]],"advance":764}},"letterA":[[[0.03999999910593033,5.455999851226807],[0,5.150000095367432],[0,0],[50,0],[50,5],[49.96799850463867,5.288000106811523],[49.87200164794922,5.51200008392334],[49.71200180053711,5.671999931335449],[49.487998962402344,5.76800012588501],[49.20000076293945,5.800000190734863],[47.033409118652344,5.900318622589111],[45.01401901245117,6.0664544105529785],[43.14701843261719,6.303868770599365],[42.27228546142578,6.45101261138916],[40.64360046386719,6.805587291717529],[39.89094161987305,7.014383316040039],[38.512245178222656,7.498406887054443],[37.88750076293945,7.775000095367432],[37.30669021606445,8.075557708740234],[36.77046585083008,8.400762557983398],[36.27947235107422,8.751296997070312],[35.83435821533203,9.12784481048584],[35.43577575683594,9.531087875366211],[35.08436965942383,9.961709022521973],[34.780792236328125,10.420391082763672],[34.52568817138672,10.907817840576172],[34.31970977783203,11.424670219421387],[34.16350173950195,11.97163200378418],[34.057716369628906,12.549385070800781],[34.00299835205078,13.158614158630371],[34,13.800000190734863],[34.033058166503906,14.39669418334961],[34.09586715698242,15.023140907287598],[34.31074523925781,16.36528968811035],[34.64462661743164,17.826446533203125],[34.856197357177734,18.601652145385742],[35.368595123291016,20.241321563720703],[46.70000076293945,51.79999923706055],[96,51.79999923706055],[107.13671875,19.04296875],[107.421875,18.121875762939453],[107.65547180175781,17.236719131469727],[107.8375015258789,16.387500762939453],[107.96797180175781,15.57421875],[108.046875,14.796875],[108.07421875,14.055468559265137],[108.05000305175781,13.350000381469727],[107.9742202758789,12.680468559265137],[107.84687805175781,12.046875],[107.66796875,11.44921875],[107.4375,10.887499809265137],[107.15547180175781,10.361719131469727],[106.8218765258789,9.871874809265137],[106.43672180175781,9.41796875],[106,9],[105.4949951171875,8.604833602905273],[104.95527648925781,8.243359565734863],[104.38127136230469,7.914111137390137],[103.7734375,7.615624904632568],[103.1322021484375,7.346435546875],[102.4580078125,7.105078220367432],[101.75129699707031,6.890088081359863],[100.2420654296875,6.533349514007568],[99.4404296875,6.388671875],[97.74531555175781,6.159375190734863],[95.9306640625,6.000390529632568],[94,5.900000095367432],[93.74800109863281,5.868000030517578],[93.552001953125,5.771999835968018],[93.41200256347656,5.611999988555908],[93.3280029296875,5.388000011444092],[93.30000305175781,5.099999904632568],[93.30000305175781,0],[156,0],[156,5.099999904632568],[155.96800231933594,5.355999946594238],[155.8719940185547,5.564000129699707],[155.71200561523438,5.723999977111816],[155.48800659179688,5.835999965667725],[155.1999969482422,5.900000095367432],[153.30743408203125,6.128078460693359],[151.5557861328125,6.441867351531982],[149.9375762939453,6.8443193435668945],[149.17616271972656,7.079716205596924],[148.4453125,7.338386058807373],[147.071533203125,7.92702054977417],[146.42674255371094,8.257722854614258],[145.2166748046875,8.993742942810059],[144.64952087402344,9.399799346923828],[143.5863037109375,10.289848327636719],[142.61166381835938,11.286272048950195],[141.71810913085938,12.392024993896484],[141.2993927001953,12.986822128295898],[140.51344299316406,14.262102127075195],[139.7898712158203,15.65408992767334],[139.1212158203125,17.165739059448242],[138.5,18.799999237060547],[83.69999694824219,171.10000610351562],[83.55599975585938,171.4239959716797],[83.36399841308594,171.67599487304688],[83.1240005493164,171.8560028076172],[82.83599853515625,171.96400451660156],[82.5,172],[75.30000305175781,172],[74.99600219726562,171.9600067138672],[74.7239990234375,171.83999633789062],[74.48400115966797,171.63999938964844],[74.2760009765625,171.36000061035156],[74.0999984741211,171],[17.299999237060547,22],[16.24477767944336,19.402141571044922],[15.521895408630371,17.785572052001953],[14.774280548095703,16.263341903686523],[13.994038581848145,14.83721923828125],[13.173274040222168,13.508978843688965],[12.304091453552246,12.280393600463867],[11.378597259521484,11.153234481811523],[10.388895988464355,10.129274368286133],[9.867500305175781,9.656547546386719],[8.766684532165527,8.790708541870117],[7.581923961639404,8.032499313354492],[6.305323600769043,7.383693218231201],[5.6301164627075195,7.100869178771973],[4.200953483581543,6.6194891929626465],[3.445023775100708,6.421375751495361],[1.845533847808838,6.111409664154053],[0.6399999856948853,5.966000080108643],[0.36000001430511475,5.863999843597412],[0.1599999964237213,5.693999767303467]],[[50.29999923706055,61.099998474121094],[50.13199996948242,61.13600158691406],[50.02799987792969,61.24399948120117],[49.987998962402344,61.42399978637695],[50.012001037597656,61.67599868774414],[50.099998474121094,62],[72.30000305175781,121.69999694824219],[72.54000091552734,122.20800018310547],[72.77999877929688,122.4520034790039],[73.0199966430664,122.43199920654297],[73.26000213623047,122.14800262451172],[73.5,121.5999984741211],[92.5,62],[92.57599639892578,61.67599868774414],[92.56400299072266,61.42399978637695],[92.46399688720703,61.24399948120117],[92.2760009765625,61.13600158691406],[92,61.099998474121094]]],"asya":[[[47.07665252685547,29.97174644470215],[46.921241760253906,29.685039520263672],[46.78495407104492,29.270130157470703],[46.497955322265625,28.663654327392578],[45.675880432128906,27.024377822875977],[44.8975944519043,25.670007705688477],[44.2289924621582,24.66948890686035],[43.736854553222656,24.02338218688965],[43.20650100708008,23.4058780670166],[42.634342193603516,22.823516845703125],[41.96515655517578,22.243640899658203],[41.90336608886719,22.232946395874023],[41.70613479614258,22.37604331970215],[41.53147888183594,22.562602996826172],[41.386940002441406,22.776020050048828],[41.258026123046875,23.03912925720215],[41.08546829223633,23.635814666748047],[41.03462600708008,23.984888076782227],[41.00810241699219,24.740575790405273],[41.03093338012695,25.15631103515625],[41.146053314208984,26.0300235748291],[42.16460037231445,30.731365203857422],[42.96278762817383,34.216949462890625],[45.662391662597656,45.3919563293457],[46.85627365112305,49.861488342285156],[47.089500427246094,50.99187088012695],[47.1912841796875,51.705352783203125],[47.23933792114258,52.70549774169922],[47.18771743774414,53.30791091918945],[47.12311553955078,53.613311767578125],[46.81929397583008,53.9998664855957],[46.406307220458984,54.28727340698242],[46.14659118652344,54.39934158325195],[45.569183349609375,54.535621643066406],[44.90371322631836,54.563148498535156],[44.534786224365234,54.53486251831055],[43.73215866088867,54.38935470581055],[42.86338424682617,54.124603271484375],[42.40135955810547,53.944679260253906],[41.43083572387695,53.487449645996094],[40.13456344604492,52.74706268310547],[38.80914306640625,51.87596893310547],[37.45697021484375,50.8770751953125],[36.08124542236328,49.753639221191406],[34.68476104736328,48.508544921875],[33.27164840698242,47.14585494995117],[31.84466552734375,45.668426513671875],[30.40740394592285,44.079917907714844],[28.96236801147461,42.38276290893555],[27.513208389282227,40.58064651489258],[26.063180923461914,38.67682647705078],[24.62604331970215,36.70872116088867],[21.673507690429688,37.26084518432617],[19.348718643188477,37.5490608215332],[18.165863037109375,37.632164001464844],[16.97235679626465,37.66709518432617],[15.770620346069336,37.64817428588867],[14.563079833984375,37.569740295410156],[13.353561401367188,37.42632293701172],[12.17639446258545,37.23960494995117],[11.039034843444824,36.9939079284668],[9.92883586883545,36.676719665527344],[9.205520629882812,36.426292419433594],[8.153973579406738,35.99552536010742],[7.144036769866943,35.499778747558594],[6.180544853210449,34.941383361816406],[5.269781589508057,34.3237190246582],[4.692492485046387,33.87895965576172],[3.6184630393981934,32.914886474609375],[2.660125732421875,31.854406356811523],[1.83282470703125,30.707763671875],[1.4692566394805908,30.099994659423828],[1.1432921886444092,29.473779678344727],[0.8552306890487671,28.828027725219727],[0.6065124273300171,28.163440704345703],[0.398590087890625,27.480731964111328],[0.23289184272289276,26.780603408813477],[0.11085815727710724,26.06378173828125],[0.03410034254193306,25.333332061767578],[0,24.2235050201416],[0.08648681640625,23.166107177734375],[0.29612427949905396,22.170928955078125],[0.6282958984375,21.232757568359375],[1.077020287513733,20.365276336669922],[1.439733862876892,19.826587677001953],[1.849877953529358,19.323528289794922],[2.561492919921875,18.6275691986084],[3.376791477203369,18.015533447265625],[4.294522285461426,17.48895835876465],[5.311254978179932,17.051807403564453],[6.4235992431640625,16.708038330078125],[7.628207206726074,16.46160316467285],[9.602432250976562,16.23601722717285],[10.947720527648926,16.186243057250977],[12.267751693725586,16.279943466186523],[13.560012817382812,16.511035919189453],[14.512399673461914,16.771265029907227],[15.753107070922852,17.227075576782227],[16.667282104492188,17.6491641998291],[17.857091903686523,18.310688018798828],[18.732091903686523,18.879985809326172],[19.86980628967285,19.728002548217773],[20.704818725585938,20.429973602294922],[21.789281845092773,21.4453182220459],[22.583545684814453,22.265514373779297],[23.61415672302246,23.429712295532227],[24.61260414123535,24.669353485107422],[25.57953453063965,25.979480743408203],[26.283832550048828,27.00470542907715],[27.19369888305664,28.422008514404297],[28.07046890258789,29.892004013061523],[29.0787296295166,31.717975616455078],[29.133325576782227,31.753398895263672],[32.484703063964844,30.852375030517578],[34.41655731201172,30.385112762451172],[36.337440490722656,30.005260467529297],[38.09926986694336,29.768543243408203],[38.15272903442383,29.731670379638672],[36.83860778808594,23.483972549438477],[36.68091583251953,21.916357040405273],[36.66477584838867,21.1754150390625],[36.69740676879883,20.473388671875],[36.78508758544922,19.806188583374023],[36.93256759643555,19.1883544921875],[37.14574432373047,18.6221923828125],[37.426658630371094,18.11858558654785],[37.79124069213867,17.667705535888672],[38.2281494140625,17.29522705078125],[38.7565803527832,16.99236488342285],[39.0605354309082,16.868579864501953],[39.72711944580078,16.688983917236328],[40.487449645996094,16.5971736907959],[40.91660690307617,16.585582733154297],[41.62642288208008,16.671649932861328],[42.3023567199707,16.828044891357422],[42.9449348449707,17.052989959716797],[43.548255920410156,17.340747833251953],[44.21360397338867,17.744129180908203],[45.10247039794922,17.293853759765625],[45.91223907470703,17.007043838500977],[46.84239959716797,16.794225692749023],[47.74689865112305,16.65044593811035],[48.892120361328125,16.523035049438477],[49.63546371459961,16.505828857421875],[50.70237731933594,16.581945419311523],[51.388511657714844,16.701465606689453],[52.360321044921875,16.981243133544922],[52.977622985839844,17.237884521484375],[53.8373908996582,17.721416473388672],[54.37108612060547,18.112945556640625],[55.1046257019043,18.802417755126953],[55.54628372192383,19.330097198486328],[55.94792556762695,19.912109375],[56.38279342651367,20.703466415405273],[56.43113327026367,20.740314483642578],[56.509307861328125,20.68682289123535],[56.73906326293945,19.77765464782715],[56.985107421875,19.1912899017334],[57.30458450317383,18.65838623046875],[57.689903259277344,18.197338104248047],[58.15827560424805,17.794780731201172],[58.69872283935547,17.467931747436523],[59.31736373901367,17.216381072998047],[60.01616668701172,17.043909072875977],[61.0890998840332,16.886882781982422],[61.7645378112793,16.87055015563965],[62.42870330810547,16.949920654296875],[63.07215118408203,17.129796981811523],[63.72332000732422,17.423717498779297],[64.37055206298828,17.830846786499023],[65.03759002685547,18.368206024169922],[65.77876281738281,19.0981502532959],[65.86053466796875,19.111858367919922],[65.89338684082031,19.035736083984375],[65.33262634277344,16.92218017578125],[63.128990173339844,15.421130180358887],[61.15668869018555,13.986078262329102],[59.42970657348633,12.607412338256836],[57.9462890625,11.270550727844238],[56.70241165161133,9.958770751953125],[55.8775634765625,8.915990829467773],[55.359886169433594,8.135968208312988],[55.06102752685547,7.612927436828613],[54.57537841796875,6.557513236999512],[54.3087043762207,5.754022121429443],[54.095550537109375,4.839846611022949],[54.0373649597168,4.471954345703125],[53.994407653808594,3.7821929454803467],[54.007789611816406,3.4467835426330566],[54.101409912109375,2.8226287364959717],[54.2783088684082,2.2559876441955566],[54.53748321533203,1.7393157482147217],[54.699745178222656,1.4979889392852783],[55.07262420654297,1.0727264881134033],[55.514610290527344,0.712963879108429],[56.020851135253906,0.4223480224609375],[56.586509704589844,0.2043914794921875],[57.202056884765625,0.06332091987133026],[57.8728141784668,0.0003906250058207661],[58.22985076904297,0],[58.96284103393555,0.06290283054113388],[59.34626388549805,0.12730102241039276],[60.13993453979492,0.32406312227249146],[61.08332061767578,0.6616576910018921],[61.97023391723633,1.0891692638397217],[62.8029899597168,1.6033141613006592],[63.583595275878906,2.2006804943084717],[64.31407165527344,2.877847194671631],[64.99650573730469,3.631396532058716],[65.63404846191406,4.459374904632568],[66.41471099853516,5.669003486633301],[67.12208557128906,6.993273735046387],[67.762939453125,8.427838325500488],[68.34030151367188,9.960470199584961],[68.8606948852539,11.587176322937012],[69.32820129394531,13.297491073608398],[69.84719848632812,15.5225830078125],[71.4778823852539,16.672399520874023],[72.9997329711914,17.930883407592773],[74.39738464355469,19.28374671936035],[75.17679595947266,20.13641357421875],[75.91889953613281,21.020055770874023],[76.01139068603516,21.001306533813477],[76.29531860351562,20.215839385986328],[76.7568588256836,19.36786460876465],[77.14481353759766,18.861083984375],[77.59204864501953,18.414264678955078],[78.10193634033203,18.027099609375],[78.67521667480469,17.703052520751953],[79.31265258789062,17.445484161376953],[80.3516845703125,17.170063018798828],[81.03517150878906,17.063648223876953],[81.71861267089844,17.053791046142578],[82.39259338378906,17.139867782592773],[83.05918884277344,17.3189754486084],[83.39842224121094,17.445886611938477],[84.0677261352539,17.766307830810547],[85.07142639160156,18.417224884033203],[85.74869537353516,18.967687606811523],[86.68949127197266,19.853271484375],[86.7610855102539,19.809093475341797],[86.97627258300781,19.289642333984375],[87.14877319335938,18.97490882873535],[87.56378173828125,18.402721405029297],[88.05171203613281,17.92974281311035],[88.32582092285156,17.726903915405273],[88.92517852783203,17.398412704467773],[89.59245300292969,17.177978515625],[90.3066177368164,17.0776309967041],[91.06571960449219,17.1023006439209],[91.45963287353516,17.163867950439453],[92.13856506347656,17.339324951171875],[92.70588684082031,17.5511417388916],[93.2779541015625,17.826671600341797],[93.84686279296875,18.159229278564453],[94.6950454711914,18.759075164794922],[95.25364685058594,19.220745086669922],[96.07423400878906,19.995159149169922],[96.609130859375,20.563365936279297],[97.38157653808594,21.478015899658203],[97.87650299072266,22.127727508544922],[98.5784683227539,23.14697265625],[99.2281494140625,24.2130126953125],[99.62779235839844,24.9427490234375],[100.17108154296875,26.056446075439453],[100.49234771728516,26.806116104125977],[100.77860260009766,27.558666229248047],[101.02629089355469,28.327112197875977],[100.82686614990234,28.704151153564453],[100.61856842041016,28.967260360717773],[100.37782287597656,29.153575897216797],[100.08590698242188,29.254650115966797],[99.79544830322266,29.251611709594727],[99.48828125,29.158538818359375],[98.64210510253906,27.66143798828125],[97.71053314208984,26.222137451171875],[96.70177459716797,24.887989044189453],[96.17578125,24.280029296875],[95.6393051147461,23.721973419189453],[95.09535217285156,23.2216854095459],[94.54933166503906,22.788787841796875],[93.72261810302734,22.2752685546875],[93.18501281738281,22.041973114013672],[92.83195495605469,21.960124969482422],[92.5350112915039,21.923053741455078],[92.27413177490234,21.928192138671875],[92.03900146484375,21.984283447265625],[91.86187744140625,22.085865020751953],[91.7262954711914,22.2352237701416],[91.62872314453125,22.437602996826172],[91.57108306884766,22.688701629638672],[91.55087280273438,23.026073455810547],[91.64128112792969,23.876367568969727],[94.3990478515625,35.665252685546875],[94.43999481201172,36.003150939941406],[94.42744445800781,36.30602264404297],[94.35431671142578,36.5907096862793],[94.22795104980469,36.8226203918457],[94.06098175048828,37.00403594970703],[93.8151626586914,37.16923141479492],[93.53082275390625,37.285011291503906],[93.20268249511719,37.36212158203125],[92.47587585449219,37.45405197143555],[91.76458740234375,37.42402267456055],[91.4118881225586,37.3585205078125],[90.70709228515625,37.11731719970703],[89.99600982666016,36.71739959716797],[89.30821228027344,36.19285202026367],[89.25347900390625,36.21233367919922],[88.79801177978516,36.628822326660156],[88.22628784179688,36.99876022338867],[87.9116439819336,37.1459846496582],[87.2551498413086,37.34912109375],[86.54693603515625,37.439064025878906],[85.79230499267578,37.4166374206543],[85.06974792480469,37.30577850341797],[84.43388366699219,37.15079879760742],[83.81163024902344,36.94370651245117],[83.20137786865234,36.68505096435547],[82.60936737060547,36.37886428833008],[81.75240325927734,35.83234405517578],[81.2031021118164,35.41237258911133],[80.41595458984375,34.704864501953125],[79.91339111328125,34.18043899536133],[79.2024917602539,33.326637268066406],[78.75418090820312,32.71006393432617],[78.12709045410156,31.724573135375977],[77.55500793457031,30.6687068939209],[77.04097747802734,29.548236846923828],[76.58802795410156,28.36895179748535],[76.19960021972656,27.138019561767578],[75.98973846435547,26.27587890625],[75.80968475341797,25.241161346435547],[74.6511001586914,23.561376571655273],[73.4231185913086,22.0391902923584],[72.6463623046875,21.197784423828125],[72.11106872558594,20.668848037719727],[71.28771209716797,19.932592391967773],[70.97264862060547,19.675434112548828],[70.91336822509766,19.663555145263672],[70.86616516113281,19.74518394470215],[74.77533721923828,34.855255126953125],[74.82737731933594,35.2033576965332],[74.8365707397461,35.50507354736328],[74.80500030517578,35.786712646484375],[74.72595977783203,36.05309295654297],[74.61526489257812,36.26359176635742],[74.45622253417969,36.45772171020508],[74.24333190917969,36.62839889526367],[74.0007553100586,36.75726318359375],[73.71800231933594,36.85529708862305],[73.03675842285156,36.96001052856445],[72.23644256591797,36.997520446777344],[71.88859558105469,36.9628791809082],[71.58516693115234,36.895301818847656],[71.3070297241211,36.790611267089844],[71.0523681640625,36.642189025878906],[70.84457397460938,36.4630126953125],[70.68040466308594,36.25944900512695],[70.54278564453125,36.0102653503418],[70.44086456298828,35.724143981933594],[68.82794952392578,30.751073837280273],[68.27384185791016,29.217010498046875],[67.50078582763672,27.341955184936523],[66.69717407226562,25.69244956970215],[66.08039093017578,24.6235294342041],[65.663818359375,23.9970760345459],[65.24467468261719,23.44488525390625],[64.822021484375,22.968677520751953],[64.19419860839844,22.415454864501953],[63.7767448425293,22.154155731201172],[63.356300354003906,21.982019424438477],[62.94477462768555,21.908000946044922],[62.49786376953125,21.966968536376953],[62.29496383666992,22.047740936279297],[61.9937858581543,22.286304473876953],[61.86565017700195,22.468725204467773],[61.69514846801758,22.911357879638672],[61.64111328125,23.198688507080078],[61.60579299926758,23.8671817779541],[61.62263870239258,24.261768341064453],[61.72587966918945,25.170459747314453],[62.05059814453125,26.82977867126465],[64.10723114013672,35.04676055908203],[64.13614654541016,35.64762496948242],[64.09334564208984,35.9051513671875],[64.01820373535156,36.122833251953125],[63.90189743041992,36.326446533203125],[63.736839294433594,36.512611389160156],[63.54399871826172,36.65808868408203],[63.05952072143555,36.86201095581055],[62.75038528442383,36.92601776123047],[61.947967529296875,36.97021484375],[61.51103973388672,36.950904846191406],[60.77293014526367,36.8264274597168],[60.450889587402344,36.7161750793457],[60.18646240234375,36.583961486816406],[59.952293395996094,36.41796112060547],[59.75791549682617,36.22175216674805],[59.60392379760742,35.99530029296875],[59.48698806762695,35.72724533081055],[59.11914825439453,34.277549743652344],[59.03928756713867,34.228614807128906],[58.98728561401367,34.286399841308594],[58.95039749145508,34.59708786010742],[58.8609733581543,34.93896484375],[58.7202033996582,35.26960372924805],[58.531822204589844,35.574676513671875],[58.2802734375,35.86943435668945],[58.05727005004883,36.07426071166992],[57.5509147644043,36.43267822265625],[56.981781005859375,36.718170166015625],[56.36016845703125,36.93285369873047],[56.02512741088867,37.01561737060547],[54.977256774902344,37.1536750793457],[53.87443161010742,37.12932205200195],[53.1265983581543,37.0212516784668],[52.38124465942383,36.83856201171875],[51.649147033691406,36.5802116394043],[50.94113540649414,36.24516677856445],[50.268062591552734,35.83237838745117],[49.644195556640625,35.343780517578125],[49.073036193847656,34.792457580566406],[48.591941833496094,34.22858428955078],[48.381778717041016,33.93244171142578],[48.038787841796875,33.336280822753906],[47.78742980957031,32.71874237060547],[47.696266174316406,32.399261474609375],[47.590538024902344,31.767974853515625],[47.57366943359375,31.440826416015625],[47.614540100097656,30.799724578857422],[47.70238494873047,30.3077335357666],[47.657413482666016,30.267248153686523],[47.475379943847656,30.264917373657227],[47.28705978393555,30.183948516845703]],[[49.48588943481445,27.456287384033203],[51.344970703125,25.505664825439453],[51.74251174926758,24.997100830078125],[52.07049560546875,24.468420028686523],[52.307472229003906,23.9140682220459],[52.43095016479492,23.330102920532227],[52.41881561279297,22.71173667907715],[52.24834442138672,22.053081512451172],[51.90235137939453,21.35993003845215],[51.4451904296875,20.894664764404297],[51.18650817871094,20.692596435546875],[50.641090393066406,20.369848251342773],[50.040653228759766,20.144969940185547],[49.42164993286133,20.035369873046875],[49.10210037231445,20.024627685546875],[48.450767517089844,20.100122451782227],[47.81023406982422,20.310718536376953],[47.49578094482422,20.46966552734375],[46.97728729248047,20.830066680908203],[46.96055221557617,20.916828155517578],[47.52293014526367,21.935327529907227],[48.065731048583984,23.063562393188477],[48.74161911010742,24.670146942138672],[48.732261657714844,24.720447540283203],[48.403953552246094,25.074005126953125],[48.38673782348633,25.129680633544922],[49.39067077636719,27.422698974609375],[49.44171905517578,27.463903427124023]],[[57.169532775878906,31.369029998779297],[57.4671745300293,31.4757022857666],[57.730857849121094,31.624675750732422],[57.97795867919922,31.81475257873535],[58.20550537109375,32.04114532470703],[58.52500534057617,32.48058319091797],[58.61773681640625,32.50151824951172],[58.646942138671875,32.4280891418457],[57.21771240234375,26.781230926513672],[57.140663146972656,26.73138427734375],[54.433441162109375,29.35687828063965],[53.55070877075195,30.336517333984375],[53.1071891784668,30.96185874938965],[52.79059600830078,31.56220054626465],[52.611534118652344,32.127052307128906],[52.57294464111328,32.66765213012695],[52.685279846191406,33.17903518676758],[52.80604934692383,33.43256759643555],[53.16056442260742,33.89306640625],[53.411956787109375,34.12042999267578],[53.70515060424805,34.33433151245117],[54.22963333129883,34.5539665222168],[54.51344680786133,34.62009811401367],[55.042724609375,34.64336395263672],[55.29155731201172,34.59984588623047],[55.51929473876953,34.51709747314453],[55.72064971923828,34.39342498779297],[55.89073944091797,34.22642135620117],[56.0242805480957,34.01277542114258],[56.117897033691406,33.73584747314453],[56.15598678588867,33.42100143432617],[56.13819122314453,33.051544189453125],[56.05756378173828,32.618072509765625],[56.04642868041992,32.22541427612305],[56.1367301940918,31.89080810546875],[56.29613494873047,31.644506454467773],[56.53669357299805,31.455724716186523],[56.85817337036133,31.356409072875977]],[[79.98182678222656,23.223907470703125],[79.98929595947266,24.004131317138672],[80.02783966064453,24.438793182373047],[80.17708587646484,25.374059677124023],[80.2901382446289,25.879730224609375],[80.72825622558594,27.364398956298828],[81.01887512207031,28.15862464904785],[81.34562683105469,28.935375213623047],[81.70537567138672,29.6871280670166],[82.09492492675781,30.4063663482666],[82.5110855102539,31.0855712890625],[82.94935607910156,31.715465545654297],[83.6468505859375,32.55907440185547],[84.1307601928711,33.03894805908203],[84.62355041503906,33.44272994995117],[85.38081359863281,33.897239685058594],[85.89041900634766,34.08699417114258],[86.40023040771484,34.17816925048828],[86.66165161132812,34.1844482421875],[87.16018676757812,34.11494827270508],[87.6677474975586,33.919769287109375],[87.81026458740234,33.76995849609375],[87.924072265625,33.58925247192383],[88.01719665527344,33.36194610595703],[88.11837768554688,32.8048210144043],[88.1119155883789,32.11615753173828],[88.0069580078125,31.315948486328125],[87.68514251708984,29.917469024658203],[87.10740661621094,27.958709716796875],[86.64860534667969,26.64288330078125],[85.9417724609375,25.012903213500977],[85.35124206542969,23.914337158203125],[84.71949768066406,22.9507999420166],[84.27815246582031,22.393646240234375],[83.60083770751953,21.713245391845703],[83.1347427368164,21.36590003967285],[82.67363739013672,21.12060546875],[82.44050598144531,21.034870147705078],[81.97477722167969,20.943866729736328],[81.29607391357422,20.98285484313965],[80.90703582763672,21.116479873657227],[80.59205627441406,21.3662109375],[80.44664001464844,21.548320770263672],[80.2203598022461,21.982995986938477],[80.12969970703125,22.25482749938965],[80.01130676269531,22.868022918701172]],[[62.226806640625,7.543847560882568],[61.49604034423828,6.202374458312988],[61.11110305786133,5.611798286437988],[60.714385986328125,5.082830905914307],[60.300567626953125,4.61383056640625],[59.8774299621582,4.218011379241943],[59.07921600341797,3.6518096923828125],[58.76334762573242,3.504965305328369],[58.4506721496582,3.4284515380859375],[58.18339157104492,3.42950439453125],[57.97294998168945,3.488626003265381],[57.781227111816406,3.611102342605591],[57.62068557739258,3.808145046234131],[57.52147674560547,4.044573783874512],[57.4745979309082,4.318429470062256],[57.4825553894043,4.664083957672119],[57.54652786254883,5.070098876953125],[57.768218994140625,5.717309474945068],[58.00444793701172,6.181180000305176],[58.31415939331055,6.6720733642578125],[58.695884704589844,7.186682224273682],[59.68598175048828,8.300320625305176],[60.987274169921875,9.534942626953125],[62.61305618286133,10.903314590454102],[63.777259826660156,11.813891410827637],[63.837890625,11.82470989227295],[63.88195037841797,11.739657402038574],[63.5423469543457,10.74072551727295],[62.907814025878906,9.068588256835938]],[[36.03385543823242,33.98595428466797],[34.13103103637695,34.47846603393555],[30.837230682373047,35.44646453857422],[30.8214111328125,35.54197311401367],[33.356422424316406,38.87519454956055],[34.92423629760742,40.82191848754883],[36.24053955078125,42.358482360839844],[37.57487487792969,43.8072624206543],[38.938140869140625,45.16156768798828],[40.33788299560547,46.41130447387695],[41.785865783691406,47.55028533935547],[42.4521369934082,48.02135467529297],[42.54262161254883,48.00731658935547],[42.555233001708984,47.95026779174805],[39.12702560424805,33.493438720703125],[39.073814392089844,33.47516632080078],[38.767127990722656,33.50627899169922],[37.97333526611328,33.61090850830078]],[[18.41952896118164,26.229297637939453],[17.385690689086914,24.956226348876953],[16.335372924804688,23.838623046875],[15.271771430969238,22.881732940673828],[14.198107719421387,22.09076499938965],[13.119604110717773,21.471851348876953],[12.306988716125488,21.122089385986328],[11.764752388000488,20.944934844970703],[11.222546577453613,20.813304901123047],[10.680719375610352,20.727813720703125],[10.1395902633667,20.689075469970703],[9.598773002624512,20.6977596282959],[9.1642427444458,20.728130340576172],[8.366528511047363,20.84783363342285],[7.9925384521484375,20.938976287841797],[7.319598197937012,21.177349090576172],[6.720794677734375,21.499414443969727],[6.215029716491699,21.894628524780273],[5.9870758056640625,22.128185272216797],[5.606259346008301,22.641803741455078],[5.445486545562744,22.931072235107422],[5.187835693359375,23.57036781311035],[5.090146064758301,23.925018310546875],[4.962740898132324,24.6856746673584],[4.940573215484619,25.431360244750977],[5.007946968078613,26.093835830688477],[5.141985893249512,26.750652313232422],[5.339041233062744,27.389972686767578],[5.747729301452637,28.315521240234375],[6.094207763671875,28.91119956970215],[6.496856689453125,29.48590660095215],[6.955267429351807,30.039575576782227],[7.46392822265625,30.566173553466797],[8.317733764648438,31.3035945892334],[8.946741104125977,31.759368896484375],[9.621960639953613,32.18430709838867],[10.3375883102417,32.57415008544922],[11.483657836914062,33.09035110473633],[12.295269966125488,33.38692092895508],[13.011770248413086,33.59954071044922],[14.085458755493164,33.8232307434082],[14.804150581359863,33.91291046142578],[15.889114379882812,33.963958740234375],[16.9837589263916,33.92180633544922],[18.095134735107422,33.793922424316406],[18.84722328186035,33.6645622253418],[19.990436553955078,33.410789489746094],[21.156475067138672,33.092002868652344],[22.253820419311523,32.74296951293945],[22.2730712890625,32.66029739379883],[21.39097023010254,30.929235458374023],[20.425548553466797,29.221466064453125],[19.433719635009766,27.652568817138672]]]};
// All outlines use thousandths of a millimetre on Clipper's integer grid.
const grid = 1000;
const point = (x,y) => ({X:Math.round(x*grid), Y:Math.round(y*grid)});
const rings = groups => groups.flatMap(g => [g.outer,...g.holes]);
function union(paths, evenOdd=false) {
  const clip = new ClipperLib.Clipper(), tree = new ClipperLib.PolyTree();
  clip.AddPaths(paths,ClipperLib.PolyType.ptSubject,true);
  const fill = evenOdd ? ClipperLib.PolyFillType.pftEvenOdd : ClipperLib.PolyFillType.pftNonZero;
  clip.Execute(ClipperLib.ClipType.ctUnion,tree,fill,fill);
  return ClipperLib.JS.PolyTreeToExPolygons(tree);
}
function offsetPaths(paths,delta,open=false) {
  const offset = new ClipperLib.ClipperOffset(2,25), out = [];
  offset.AddPaths(paths,ClipperLib.JoinType.jtRound,open ? ClipperLib.EndType.etOpenRound : ClipperLib.EndType.etClosedPolygon);
  offset.Execute(out,delta*grid);
  return out;
}
function connectedBase(paths,radius=1.25) {
  let groups = union(paths);
  while(groups.length>1) {
    let best=Infinity, bridge;
    for(const a of groups[0].outer) for(const group of groups.slice(1)) for(const b of group.outer) {
      const dist=(a.X-b.X)**2+(a.Y-b.Y)**2;
      if(dist<best){best=dist;bridge=[a,b]}
    }
    const next=union([...rings(groups),...offsetPaths([bridge],radius,true)]);
    if(next.length>=groups.length)throw Error('Bu harfler birleştirilemedi.');
    groups=next;
  }
  return groups;
}

function bounds(paths){
  const points=paths.flat(),xs=points.map(p=>p.X/grid),ys=points.map(p=>p.Y/grid);
  const x=Math.min(...xs),y=Math.min(...ys);
  return {x,y,w:Math.max(...xs)-x,h:Math.max(...ys)-y};
}
function fit(paths,maxW,maxH,cx,cy){
  const box=bounds(paths),s=Math.min(maxW/box.w,maxH/box.h);
  return paths.map(loop=>loop.map(p=>point(cx+s*(p.X/grid-box.x-box.w/2),cy+s*(p.Y/grid-box.y-box.h/2))));
}
function placeWord(body,letters){
  const footprint=rings(body),word=rings(letters);
  const range=Math.max(0,(bounds(footprint).w-bounds(word).w)/2);
  let best=letters,bestArea=0;
  for(const [x,y] of [[0,0],[0,-9],[-range*.75,0],[range*.75,0],[0,-16],[0,15],[-range,-8],[range,-8]]){
    const shifted=word.map(loop=>loop.map(p=>point(p.X/grid+x,p.Y/grid+y)));
    const clip=new ClipperLib.Clipper(),overlap=[];
    clip.AddPaths(footprint,ClipperLib.PolyType.ptSubject,true);
    clip.AddPaths(shifted,ClipperLib.PolyType.ptClip,true);
    clip.Execute(ClipperLib.ClipType.ctIntersection,overlap,1,1);
    const area=overlap.reduce((sum,loop)=>sum+ClipperLib.Clipper.Area(loop),0)/(grid*grid);
    if(area>bestArea){bestArea=area;best=union(shifted)}
    if(area>=38)break;
  }
  if(bestArea<5)throw Error('Yazının yapışması için daha uzun bir isim gir.');
  return best;
}
function monogram(name){
  const initial=name[0]?.toLocaleUpperCase('tr-TR');
  if(!initial || name.length>16 || [...name].some(c=>c!==' '&&!Object.hasOwn(alphabet.writing,c)))throw Error('1–16 harfli bir isim gir. Türkçe harfler ve boşluk kullanabilirsin.');
  const asya=name==='Asya';
  const paths=(initial==='A'?alphabet.letterA:alphabet.initials[initial].paths).map(loop=>loop.map(([x,y])=>point(x,y)));
  const shape=fit(paths,Infinity,86,0,43);
  const broad=bounds(shape).w;
  let body=union(shape);
  if(initial!=='A'){
    const foot=Math.max(20,broad*.39);
    const strip=[[-foot,0],[foot,0],[foot,3.6],[-foot,3.6]].map(([x,y])=>point(x,y));
    body=connectedBase([...rings(body),strip],2.4);
  }
  let letters;
  if(asya){
    letters=union(alphabet.asya.map(loop=>loop.map(([x,y])=>point(x/2-25.25,y/2+19))));
  }else{
    const word=[];
    let pen=0;
    for(const c of name){
      if(c===' '){pen+=210;continue}
      const glyph=alphabet.writing[c];
      for(const loop of glyph.paths)word.push(loop.map(([x,y])=>point(pen+x,y)));
      pen+=glyph.advance;
    }
    const width=Math.max(54,Math.min(82,broad*.84));
    const strokes=fit(word,width,29,0,35);
    letters=placeWord(body,connectedBase(offsetPaths(rings(union(strokes)),.31),.65));
  }
  return {name,initial,asya,body,letters};
}

function setupSet(panel,download){
  const get=id=>panel.getElementById(id);
  const palette=[['Pudra pembe','#e79bab'],['Leylak','#a392cc'],['Nane','#86bdac'],['Buz mavisi','#8abada'],['Bordo','#913e54'],['Antrasit','#4a5059']];
  const titles=['İsimlik seti','Masa isimliği','Buzdolabı magneti'];
  const sizes=['20 cm masa isimliği + 8,6 cm magnet','20 cm','8,6 cm'];
  let model,choice=0,color=0;
  const code=()=>[['S','T','F'][choice],color];
  function path(groups){
    return rings(groups).map(loop=>'M'+loop.map(p=>p.X/grid+' '+(-p.Y/grid)).join('L')+'Z').join('');
  }
  function draw(){
    const base=path(model.body),word=path(model.letters),shade=palette[color][1];
    const width=Math.max(bounds(rings(model.body)).w,bounds(rings(model.letters)).w);
    const scale=Math.min(4.25,(choice===0?357:510)/width);
    function product(x,y,s,side){
      const depth=Array.from({length:side*3},(_,i)=>'<use href="#bodyShape" x="'+(-i/3)+'" y="'+i/5+'"/>').join('');
      return `<g transform="translate(${x} ${y}) scale(${s})">
        <ellipse cx="0" cy="1" rx="${width*.5}" ry="2" fill="#663631" opacity=".19" filter="url(#soft)"/>
        <g fill="${shade}">${depth}</g><g opacity=".18" fill="#5a2531">${depth}</g>
        <use href="#bodyShape" fill="${shade}"/><use href="#bodyShape" fill="url(#shine)"/>
        <path d="${word}" transform="translate(.35 1)" fill="#73343d" opacity=".35" filter="url(#soft)"/>
        <path d="${word}" fill="#fffaf5" fill-rule="evenodd"/></g>`;
    }
    const both=choice===0;
    get('preview').innerHTML=`<defs><filter id="soft" x="-50%" y="-200%" width="200%" height="500%"><feGaussianBlur stdDeviation=".8"/></filter>
      <linearGradient id="shine" x2=".6" y2="1"><stop stop-color="white" stop-opacity=".28"/><stop offset="1" stop-color="white" stop-opacity="0"/></linearGradient>
      <path id="bodyShape" fill-rule="evenodd" d="${base}"/></defs>
      <path d="M0 370 Q300 352 600 370 V480 H0Z" fill="#fff6eb" opacity=".5"/>
      ${choice===2?'':product(both?211:305,410,scale,5)}
      ${choice===1?'':product(both?495:300,both?418:402,both?scale*.43:scale,1)}`;
    get('preview').setAttribute('aria-label',model.name+' · '+titles[choice]+' · '+palette[color][0]);
  }
  function refresh(){
    get('colorName').textContent=palette[color][0];
    for(const [id,index] of [['choices',choice],['colors',color]]){
      [...get(id).children].forEach((b,i)=>b.setAttribute('aria-pressed',String(i===index)));
    }
    if(!model)return;
    draw();
    if(download)get('hint').textContent=(model.asya?'Beyaz yazıyı ön yüzdeki oyuğa yerleştir.':'Beyaz yazıyı harfin ön yüzüne yapıştır.')+(choice===1?'':' Magnetin arkasında iki adet Ø6,2 × 1,9 mm yuva var.');
  }
  function update(){
    try{
      model=monogram(get('name').value.trim().normalize('NFC').replace(/ +/g,' '));
      refresh();get('error').textContent='';get('save').disabled=false;
    }catch(e){model=null;get('preview').replaceChildren();get('error').textContent=e.message;get('save').disabled=true}
  }
  palette.forEach(([name,hex],i)=>{
    const b=document.createElement('button');b.type='button';b.style.background=hex;b.title=name;b.setAttribute('aria-label',name);
    b.onclick=()=>{color=i;refresh()};get('colors').append(b);
  });
  [...get('choices').children].forEach((b,i)=>b.onclick=()=>{choice=i;refresh()});
  get('name').oninput=update;
  if(download)get('save').textContent='STL dosyalarını indir (.zip)';
  else panel.quote=code;
  get('save').onclick=()=>{
    if(!model)return;
    if(download){
      try{download(model,choice,palette[color][0]);get('error').textContent=''}
      catch(e){get('error').textContent=e.message}
    }else addItem({title:titles[choice],name:model.name,phone:'',info:[sizes[choice],palette[color][0]+' '+model.initial,'Beyaz yazı'],code:code()});
  };
  update();
}

panel.innerHTML="<style>\n:host,body{font:16px \"Segoe UI\",sans-serif;background:#f7f6f3;color:#203d39}body{margin:0}*{box-sizing:border-box}\n.set{max-width:1160px;margin:auto;padding:clamp(12px,3vw,36px);display:grid;grid-template-columns:minmax(0,1.55fr) minmax(300px,1fr);gap:20px;align-items:start}\nfigure,article{margin:0;overflow:hidden;border:1px solid #dedfd6;border-radius:22px;background:#fffefa}\nfigure{background:radial-gradient(ellipse at 40% 28%,#fff4ec,#e4cbbf);position:relative}\nsvg{display:block;width:100%;aspect-ratio:1.25}article{padding:clamp(16px,2.1vw,28px)}\nh2{font-size:30px;letter-spacing:-1px;margin:0 0 16px}button,input{font:inherit;color:inherit}\nbutton{cursor:pointer}label,legend{font-weight:650}input{width:100%;border:1px solid #b5c4bd;background:white;border-radius:10px;padding:11px;margin:6px 0 16px}\nfieldset{border:0;padding:0;margin:0 0 14px}legend{padding:0 0 8px}\n#choices{display:grid;gap:6px}#choices button{display:flex;justify-content:space-between;align-items:center;text-align:left;background:#fff;border:1px solid #d5ddd6;border-radius:10px;padding:10px 12px;gap:6px}\n#choices button[aria-pressed=true]{border-color:#20584c;background:#e6f2ec;box-shadow:inset 0 0 0 1px #20584c}\nsmall{font-size:14px;color:#52645e}#colors{display:flex;flex-wrap:wrap;gap:10px;margin:3px}\n#colors button{width:34px;height:34px;border-radius:50%;border:3px solid #fffefa;outline:1px solid #cbd2cb}#colors button[aria-pressed=true]{outline:3px solid #20584c}\n#save{width:100%;border:0;border-radius:10px;background:#20584c;color:white;font-weight:700;padding:14px}#save:disabled{opacity:.5}\n#error{color:#96341f}#error:empty{display:none}#hint{line-height:1.45;margin:12px 0 0;font-size:14px}\n@media(max-width:750px){.set{grid-template-columns:1fr;max-width:590px;gap:12px}svg{max-height:315px}h2{font-size:26px}}\n</style>\n<div class=\"set\"><figure><svg id=\"preview\" viewBox=\"0 0 600 480\" role=\"img\"></svg></figure>\n<article><h2>Masa isimliği ve magnet</h2>\n<label for=\"name\">İsim</label><input id=\"name\" value=\"Asya\" maxlength=\"16\" autocomplete=\"off\" spellcheck=\"false\">\n<fieldset><legend>Ürün</legend><div id=\"choices\">\n<button type=\"button\"><b>İsimlik seti</b><small>20 cm + 8,6 cm</small></button>\n<button type=\"button\"><b>Masa isimliği</b><small>20 cm</small></button>\n<button type=\"button\"><b>Buzdolabı magneti</b><small>8,6 cm</small></button>\n</div></fieldset>\n<fieldset><legend>Baş harf rengi · <span id=\"colorName\"></span></legend><div id=\"colors\"></div></fieldset>\n<p id=\"error\" role=\"status\"></p><button id=\"save\" type=\"button\">Sepete ekle</button>\n<p id=\"hint\">İsim beyaz el yazısıyla hazırlanır.</p></article></div>\n";setupSet(panel,null);
};
/*Copyright 2018 The Pacifico Project Authors (https://github.com/googlefonts/Pacifico)

This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
http://scripts.sil.org/OFL


-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded, 
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.

                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright 2018 The Roboto Slab Project Authors (https://github.com/googlefonts/robotoslab)

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.*/