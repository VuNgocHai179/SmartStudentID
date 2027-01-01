
import com.licel.jcardsim.base.Simulator;
import javacard.framework.AID;
import java.math.BigInteger;
import java.security.*;
import java.security.interfaces.*;
import java.security.spec.*;
import java.util.*;
import java.io.ByteArrayOutputStream;

public class AppletRun {
  static Simulator sim = new Simulator();
  static final byte[] CA = hex("A00000006203010C0601"), WA = hex("A00000006203010C0701");
  static int pass, fail, n;
  static byte[] hex(String s){ s=s.replace(" ",""); byte[] b=new byte[s.length()/2]; for(int i=0;i<b.length;i++) b[i]=(byte)Integer.parseInt(s.substring(2*i,2*i+2),16); return b; }
  static String h(byte[] b){ StringBuilder s=new StringBuilder(); for(byte x:b) s.append(String.format("%02X",x)); return s.toString(); }
  static byte[] cat(byte[]... a){ ByteArrayOutputStream o=new ByteArrayOutputStream(); for(byte[] x:a) o.write(x,0,x.length); return o.toByteArray(); }
  static byte[] i4(long v){ return new byte[]{(byte)(v>>24),(byte)(v>>16),(byte)(v>>8),(byte)v}; }
  static byte[] data; static int sw;
  static int tx(int ins,int p1,int p2,byte[] d){
    byte[] c = d==null||d.length==0 ? new byte[]{(byte)0x80,(byte)ins,(byte)p1,(byte)p2,0} : cat(new byte[]{(byte)0x80,(byte)ins,(byte)p1,(byte)p2,(byte)d.length},d,new byte[]{0});
    byte[] r=sim.transmitCommand(c); data=Arrays.copyOf(r,r.length-2); sw=((r[r.length-2]&255)<<8)|(r[r.length-1]&255); return sw; }
  static void sel(byte[] a){ byte[] r=sim.selectAppletWithResult(new AID(a,(short)0,(byte)a.length)); data=Arrays.copyOf(r,r.length-2); sw=((r[r.length-2]&255)<<8)|(r[r.length-1]&255); }
  static void ck(String name, boolean ok, String got){ n++; if(ok)pass++; else fail++; System.out.println((ok?"PASS":"FAIL")+"|"+name+"|"+got); }
  static void sw(String name,int want){ ck(name, sw==want, String.format("SW %04X",sw)+(data.length>0?", "+data.length+" byte: "+(data.length>24?h(data).substring(0,32)+"...":h(data)):"")); }
  static byte[] pin(String p){ return p.getBytes(); }
  static byte[] chg(String a,String b){ return cat(new byte[]{6},pin(a),new byte[]{6},pin(b)); }
  static PublicKey key() throws Exception { tx(0x13,1,0,null); byte[] m=data; tx(0x13,2,0,null); byte[] e=data; return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(new BigInteger(1,m),new BigInteger(1,e))); }
  static boolean ver(PublicKey k, byte[] msg, byte[] sig) throws Exception { Signature s=Signature.getInstance("SHA1withRSA"); s.initVerify(k); s.update(msg); return s.verify(sig); }

  public static void main(String[] z) throws Exception {
    sim.installApplet(new AID(CA,(short)0,(byte)CA.length), smartstudent.SmartCampusApplet.class);
    sim.installApplet(new AID(WA,(short)0,(byte)WA.length), bankwallet.BankWalletApplet.class);
    System.out.println("#CAMPUS");
    sel(CA); sw("SELECT SmartCampusApplet",0x9000);
    tx(0x20,0,0,pin("abc")); sw("Ghi ho so khi chua VERIFY PIN",0x6982);
    tx(0x12,0,0,pin("88888888")); sw("Dung PUK khi the chua ca nhan hoa PUK",0x6985);
    tx(0x10,0,0,pin("000000")); sw("VERIFY sai PIN lan 1",0x63C2);
    tx(0x10,0,0,pin("1234")); sw("VERIFY PIN 4 so",0x6700);
    tx(0x10,0,0,pin("123456")); sw("VERIFY dung PIN mac dinh",0x9000);
    tx(0x16,0,0,pin("73519264")); sw("Nap PUK rieng lan dau",0x9000);
    tx(0x16,0,0,pin("11111111")); sw("Nap PUK lan hai",0x6985);
    byte[] prof="CT070318|Vu Ngoc Hai|15/08/2003|CT7C|CNTT".getBytes("UTF-8");
    tx(0x20,0,0,prof); sw("Ghi ho so "+prof.length+" byte",0x9000);
    tx(0x21,1,0,null); byte[] c1=data; sw("Doc ban ma (IV + AES-CBC)",0x9000);
    tx(0x20,0,0,prof); tx(0x21,1,0,null); byte[] c2=data; ck("Ghi lai cung noi dung cho ban ma khac", !Arrays.equals(c1,c2)&&c1.length==c2.length, h(c1).substring(0,16)+"... / "+h(c2).substring(0,16)+"...");
    tx(0x21,0,0,null); ck("Doc ho so giai ma khop ban ro", Arrays.equals(data,prof), new String(data,"UTF-8"));
    for(int[] p: new int[][]{{15,32},{16,48},{17,48},{239,256}}){ byte[] b=new byte[p[0]]; for(int i=0;i<b.length;i++) b[i]=(byte)i; tx(0x20,0,0,b); int s=sw; tx(0x21,1,0,null); int rl=data.length; tx(0x21,0,0,null); ck("Bien do dai "+p[0]+" byte -> ban ma "+p[1], s==0x9000&&rl==p[1]&&Arrays.equals(data,b),"ban ma "+rl+" byte"); }
    tx(0x20,0,0,new byte[240]); sw("Ho so 240 byte",0x6700);
    tx(0x20,0,0,prof); tx(0x21,1,0,null); byte[] c3=data;
    tx(0x11,0,0,chg("123456","246810")); sw("Doi PIN 123456 -> 246810",0x9000);
    tx(0x21,1,0,null); ck("Doi PIN giu nguyen ban ma ho so", Arrays.equals(data,c3), "trung khop "+data.length+" byte");
    sel(CA); tx(0x21,0,0,null); sw("Doc ho so sau khi SELECT lai (het phien)",0x6982);
    tx(0x10,0,0,pin("123456")); sw("VERIFY PIN cu",0x63C2);
    tx(0x10,0,0,pin("246810")); tx(0x21,0,0,null); ck("PIN moi doc duoc ho so cu", Arrays.equals(data,prof), String.format("SW %04X",sw));
    byte[] av=new byte[3500]; new Random(7).nextBytes(av); int pk=0; boolean ok=true;
    for(int o=0;o<av.length;o+=240){ tx(0x22,o>>8,o&255,Arrays.copyOfRange(av,o,Math.min(o+240,av.length))); ok&=sw==0x9000; pk++; }
    ByteArrayOutputStream out=new ByteArrayOutputStream(); for(int o=0;o<av.length;o+=240){ tx(0x23,o>>8,o&255,null); out.write(data,0,data.length);} ck("Anh 3500 byte: tai len/xuong "+pk+" goi", ok&&Arrays.equals(out.toByteArray(),av), pk+" goi, "+out.size()+" byte khop");
    tx(0x22,0x1F,0xF0,new byte[17]); sw("Manh anh vuot 8192 byte",0x6A84);
    PublicKey ck=key(); byte[] ch=new byte[16]; new SecureRandom().nextBytes(ch);
    sel(CA); tx(0x14,0,0,ch); ck("Ky thu thach 16 byte, xac minh bang khoa cong khai", sw==0x9000&&ver(ck,ch,data), String.format("SW %04X, chu ky %d byte, hop le",sw,data.length));
    tx(0x14,0,0,new byte[10]); sw("Ky du lieu 10 byte",0x6700);
    tx(0x14,0,0,new byte[17]); sw("Ky 17 byte khi chua co PIN",0x6982);
    byte[] at=cat(hex("0001"),i4(0x676A0000L),i4(5)); tx(0x31,1,0,at); sw("Diem danh khi chua co PIN",0x6982);
    tx(0x10,0,0,pin("246810")); tx(0x31,1,0,at); byte[] sg=data; ck("Bien lai diem danh ky tren INS||P1||du lieu", sw==0x9000&&ver(ck,cat(hex("3101"),at),sg), "chu ky "+sg.length+" byte hop le");
    ck("Bien lai diem danh khong dung duoc lam bien lai muon/tra sach", !ver(ck,cat(hex("3102"),at),sg)&&!ver(ck,cat(hex("3201"),at),sg), "xac minh that bai nhu mong doi");
    sel(CA); boolean b5=true; for(int i=1;i<=5;i++){ tx(0x31,2,0,cat(new byte[]{2,(byte)i},i4(0x676A0000L+i))); b5&=sw==0x9000; } ck("Muon 5 cuon khong can PIN",b5,"5 lan SW 9000");
    tx(0x31,2,0,cat(hex("0201"),i4(1))); sw("Muon trung cuon dang muon",0x6985);
    tx(0x31,2,0,cat(hex("0206"),i4(1))); sw("Muon cuon thu 6",0x6A84);
    tx(0x32,1,0,cat(hex("0203"),i4(0x676A0100L))); ck("Tra sach, chu ky hop le", sw==0x9000&&ver(ck,cat(hex("3201"),hex("0203"),i4(0x676A0100L)),data), String.format("SW %04X",sw));
    tx(0x32,1,0,cat(hex("0203"),i4(1))); sw("Tra cuon khong muon",0x6A83);
    tx(0x10,0,0,pin("246810")); tx(0x30,0,0,null); sw("Doc trang thai hoc vu",0x9000);
    tx(0x33,0,0,null); ck("Nhat ky vong", sw==0x9000&&data[0]==7, data[0]+" muc, "+data.length+" byte");
    javax.crypto.Cipher rc=javax.crypto.Cipher.getInstance("RSA/ECB/PKCS1Padding"); rc.init(1,ck); byte[] ct=rc.doFinal("SmartStudentID".getBytes()); tx(0x15,0,0,ct); ck("Giai ma RSA tren the", new String(data).equals("SmartStudentID"), new String(data));
    tx(0x10,0,0,pin("000000")); tx(0x10,0,0,pin("000000")); sw("Sai PIN lan 2",0x63C1); tx(0x21,1,0,null); sw("Sau khi sai PIN, khoa du lieu bi xoa",0x6982); tx(0x10,0,0,pin("000000")); sw("Sai PIN lan 3: khoa the",0x6983);
    tx(0x10,0,0,pin("246810")); sw("PIN dung khi the da khoa",0x6983);
    tx(0x31,2,0,cat(hex("0203"),i4(1))); sw("Muon sach bang the bi khoa",0x6983);
    tx(0x12,3,0,pin("00000000135790")); sw("Dat lai PIN voi PUK sai",0x63C4);
    tx(0x12,3,0,pin("73519264135790")); sw("Dat lai PIN voi PUK dung",0x9000);
    tx(0x10,0,0,pin("135790")); sw("VERIFY PIN vua dat lai",0x9000); tx(0x21,0,0,null); ck("Quen PIN van doc duoc ho so cu", Arrays.equals(data,prof), String.format("SW %04X",sw));
    tx(0x12,1,0,pin("73519264")); sw("Quan tri khoa the bang PUK",0x9000); tx(0x14,0,0,ch); sw("The bi quan tri khoa khong ky",0x6983);
    tx(0x12,3,0,pin("73519264135790")); sw("Dat lai PIN khi bi quan tri khoa",0x6985);
    tx(0x12,0,0,pin("73519264")); sw("Quan tri mo khoa the",0x9000);
    System.out.println("#WALLET");
    tx(0x10,0,0,pin("135790")); sel(WA); sw("SELECT BankWalletApplet",0x9000);
    tx(0x42,0,0,null); sw("Doc so du khi chua co PIN vi",0x6982);
    tx(0x10,0,0,pin("135790")); sw("PIN the khong mo duoc vi",0x63C2);
    tx(0x10,0,0,pin("123456")); sw("VERIFY PIN vi",0x9000);
    tx(0x42,0,0,null); ck("So du ban dau", h(data).equals("0007A120"), h(data)+" = "+new BigInteger(1,data)+" d");
    tx(0x43,0,0,null); sw("Xin thu thach khi chua nap khoa phat hanh",0x6985);
    KeyPairGenerator g=KeyPairGenerator.getInstance("RSA"); g.initialize(1024); KeyPair is=g.generateKeyPair(); byte[] m=((RSAPublicKey)is.getPublic()).getModulus().toByteArray(); if(m.length==129) m=Arrays.copyOfRange(m,1,129);
    tx(0x16,0,0,pin("73519264")); tx(0x16,1,0,m); sw("Nap modulus nha phat hanh",0x9000); tx(0x16,2,0,hex("010001")); sw("Nap so mu nha phat hanh",0x9000); tx(0x16,1,0,m); sw("Ghi de khoa phat hanh",0x6985);
    PublicKey wk=key(); long ts=0x676A1000L;
    tx(0x43,0,0,null); byte[] chal=data; sw("Lay thu thach nap tien 8 byte",0x9000);
    byte[] amt=i4(100000), t=i4(ts); Signature s=Signature.getInstance("SHA1withRSA"); s.initSign(is.getPrivate()); s.update(cat(chal,amt,t)); byte[] isg=s.sign();
    byte[] credit=cat(amt,t,isg); tx(0x40,0,0,credit); ck("Nap 100.000 d co chu ky phat hanh, bien lai 13 byte hop le", sw==0x9000&&ver(wk,cat(hex("40"),amt,i4(600000),t),data), String.format("SW %04X",sw));
    tx(0x40,0,0,credit); sw("Phat lai lenh nap (chua VERIFY lai)",0x6982);
    tx(0x10,0,0,pin("123456")); tx(0x40,0,0,credit); sw("Phat lai lenh nap (da VERIFY lai)",0x6985);
    tx(0x43,0,0,null); s.initSign(is.getPrivate()); s.update(cat(data,amt,t)); isg=s.sign(); tx(0x40,0,0,cat(i4(9000000),t,isg)); sw("Sua so tien sau khi nha phat hanh ky",0x6982);
    tx(0x43,0,0,null); byte[] big=i4(49500000); s.initSign(is.getPrivate()); s.update(cat(data,big,t)); tx(0x40,0,0,cat(big,t,s.sign())); sw("Nap vuot tran 50.000.000 d",0x6A84);
    byte[] pay=i4(50000), t2=i4(ts+60); tx(0x41,0,0,cat(pay,t2)); ck("Thanh toan 50.000 d, bien lai hop le", sw==0x9000&&ver(wk,cat(hex("41"),pay,i4(550000),t2),data), String.format("SW %04X",sw));
    tx(0x41,0,0,cat(pay,i4(ts+61))); sw("Thanh toan tiep khong nhap lai PIN",0x6982);
    tx(0x10,0,0,pin("123456")); tx(0x41,0,0,cat(i4(550001),t2)); sw("Thanh toan qua so du",0x6985);
    tx(0x41,0,0,cat(i4(0),t2)); sw("Thanh toan 0 d",0x6984);
    tx(0x42,0,0,null); ck("So du sau giao dich", new BigInteger(1,data).intValue()==550000, h(data)+" = "+new BigInteger(1,data)+" d");
    tx(0x33,0,0,null); ck("Nhat ky vi", data[0]==2, h(data));
    sel(CA); tx(0x21,0,0,null); sw("Chuyen applet lam mat phien PIN the",0x6982);
    System.out.println("TOTAL "+n+" pass="+pass+" fail="+fail);
    System.exit(fail==0 ? 0 : 1);
  }
}