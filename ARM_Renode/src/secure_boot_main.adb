with Board;
with Debug;

with Secure_Boot;
with Trusted_Crypto;

use Secure_Boot;

procedure Secure_Boot_Main is

   S : Boot_State;

   D1 : constant Digest_Type :=
     Trusted_Crypto.Compute_Digest (1001);

   D2 : constant Digest_Type :=
     Trusted_Crypto.Compute_Digest (2002);

   M : Manifest;

   Result : Verification_Result;

begin

   Board.Initialize;

   Debug.Put_Line
     ("SECURE BOOTLOADER STARTED");


   Initialize
     (S,
      Initial_Version => 1,
      Initial_Digest  => D1);

   Debug.Put_Line
     ("Known-good firmware V1 loaded");


   M :=
     (Parse           => Parsed_OK,
      Device          => STM32F746,
      Version         => 2,
      Size            => 4_096,
      Target          => Slot_B,
      Expected_Digest => D2,
      Signature_Tag   => Byte (16#A5#));


   Verify_Update
     (M                 => M,
      Signature_OK      =>
        Trusted_Crypto.Signature_Valid
          (M.Signature_Tag),
      Actual_Digest     =>
        Trusted_Crypto.Compute_Digest
          (2002),
      Highest_Confirmed =>
        S.Highest_Confirmed,
      Expected_Target   =>
        Inactive_Slot (S),
      Result            =>
        Result);


   if Result.Accepted then

      Debug.Put_Line
        ("V2 SECURITY CHECKS PASSED");

      Begin_Install
        (S,
         M,
         D2);

      Debug.Put_Line
        ("V2 WRITING TO SECONDARY SLOT");

      Finish_Install (S);

      Debug.Put_Line
        ("V2 VERIFIED");

      Start_Trial (S);

      Debug.Put_Line
        ("V2 TRIAL BOOT");

      Report_Trial_Result
        (S,
         Success => True);

      Debug.Put_Line
        ("V2 CONFIRMED");

   else

      Debug.Put_Line
        ("V2 REJECTED");

   end if;


   --------------------------------------------------
   -- REPLAY ATTACK TEST
   --------------------------------------------------

   M :=
     (Parse           => Parsed_OK,
      Device          => STM32F746,
      Version         => 1,
      Size            => 4_096,
      Target          => Inactive_Slot (S),
      Expected_Digest => D1,
      Signature_Tag   => Byte (16#A5#));


   Verify_Update
     (M                 => M,
      Signature_OK      =>
        Trusted_Crypto.Signature_Valid
          (M.Signature_Tag),
      Actual_Digest     => D1,
      Highest_Confirmed =>
        S.Highest_Confirmed,
      Expected_Target   =>
        Inactive_Slot (S),
      Result            =>
        Result);


   if not Result.Accepted
     and then Result.Reason = Rollback_Attempt
   then

      Debug.Put_Line
        ("REPLAY ATTACK REJECTED");

   else

      Debug.Put_Line
        ("ERROR: REPLAY POLICY FAILED");

   end if;


   --------------------------------------------------
   -- FAILED TRIAL / ROLLBACK TEST
   --------------------------------------------------

   M :=
     (Parse           => Parsed_OK,
      Device          => STM32F746,
      Version         => 3,
      Size            => 4_096,
      Target          => Inactive_Slot (S),
      Expected_Digest =>
        Trusted_Crypto.Compute_Digest (3003),
      Signature_Tag   => Byte (16#A5#));


   Verify_Update
     (M                 => M,
      Signature_OK      => True,
      Actual_Digest     =>
        Trusted_Crypto.Compute_Digest (3003),
      Highest_Confirmed =>
        S.Highest_Confirmed,
      Expected_Target   =>
        Inactive_Slot (S),
      Result            =>
        Result);


   if Result.Accepted then

      Begin_Install
        (S,
         M,
         Trusted_Crypto.Compute_Digest (3003));

      Finish_Install (S);

      Start_Trial (S);

      Debug.Put_Line
        ("V3 TRIAL STARTED");

      Report_Trial_Result
        (S,
         Success => False);

      Debug.Put_Line
        ("V3 FAILED - AUTOMATIC ROLLBACK");

   end if;


   if S.Highest_Confirmed = 2 then

      Debug.Put_Line
        ("KNOWN-GOOD V2 RESTORED");

   end if;


   Debug.Put_Line
     ("SECURE BOOT DEMO COMPLETE");


   loop
      null;
   end loop;

end Secure_Boot_Main;