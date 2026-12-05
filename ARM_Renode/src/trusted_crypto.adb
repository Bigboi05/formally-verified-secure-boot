with Secure_Boot;

package body Trusted_Crypto is

   --------------------------------------------------
   -- IMPORTANT:
   --
   -- THIS IS A SPRINT / DEMO STUB.
   -- THIS IS NOT REAL CRYPTOGRAPHY.
   --
   -- Replace these functions with an established
   -- crypto library before claiming final
   -- cryptographic verification.
   --------------------------------------------------

   function Signature_Valid
     (Signature_Tag : Secure_Boot.Byte)
      return Boolean
   is
   begin

      return
        Natural (Signature_Tag) =
        16#A5#;

   end Signature_Valid;


   function Compute_Digest
     (Payload_Id : Natural)
      return Secure_Boot.Digest_Type
   is

      D : Secure_Boot.Digest_Type :=
        (others => 0);

   begin

      for I in D'Range loop

         D (I) :=
           Secure_Boot.Byte
             ((Payload_Id mod 256
               + I * 17)
              mod 256);

      end loop;

      return D;

   end Compute_Digest;

end Trusted_Crypto;