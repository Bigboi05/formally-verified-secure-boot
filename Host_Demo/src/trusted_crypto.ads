with Secure_Boot;

package Trusted_Crypto is

   function Signature_Valid
     (Signature_Tag : Secure_Boot.Byte)
      return Boolean;


   function Compute_Digest
     (Payload_Id : Natural)
      return Secure_Boot.Digest_Type;

end Trusted_Crypto;