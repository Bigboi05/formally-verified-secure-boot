with Interfaces;

package Secure_Boot
  with SPARK_Mode => On
is

   subtype Byte is Interfaces.Unsigned_8;

   Digest_Length   : constant Positive := 32;
   Manifest_Length : constant Positive := 45;

   type Digest_Type is
     array (Positive range 1 .. Digest_Length) of Byte;

   type Package_Bytes is
     array (Positive range 1 .. Manifest_Length) of Byte;

   subtype Received_Length is
     Natural range 0 .. Manifest_Length;


   --------------------------------------------------
   -- DEVICE AND FIRMWARE TYPES
   --------------------------------------------------

   type Device_Id is
     (STM32F746,
      Unknown_Device);

   type Firmware_Version is
     range 0 .. 65_535;

   type Image_Size is
     range 0 .. 65_535;

   Max_Image_Size : constant Image_Size :=
     60_000;


   --------------------------------------------------
   -- SLOT MANAGEMENT
   --------------------------------------------------

   type Slot_Id is
     (Slot_A,
      Slot_B);

   type Slot_Status is
     (Empty,
      Writing,
      Verified,
      Trial,
      Confirmed,
      Invalid);


   --------------------------------------------------
   -- MANIFEST PARSING
   --------------------------------------------------

   type Parse_Status is
     (Parsed_OK,
      Malformed,
      Truncated);


   type Manifest is record

      Parse : Parse_Status :=
        Malformed;

      Device : Device_Id :=
        Unknown_Device;

      Version : Firmware_Version :=
        0;

      Size : Image_Size :=
        0;

      Target : Slot_Id :=
        Slot_A;

      Expected_Digest : Digest_Type :=
        (others => 0);

      Signature_Tag : Byte :=
        0;

   end record;


   --------------------------------------------------
   -- ACCEPT / REJECT RESULTS
   --------------------------------------------------

   type Reject_Reason is
     (No_Reject,
      Malformed_Package,
      Truncated_Package,
      Bad_Signature,
      Wrong_Device,
      Rollback_Attempt,
      Invalid_Size,
      Wrong_Destination,
      Digest_Mismatch);


   type Verification_Result is record

      Accepted : Boolean :=
        False;

      Reason : Reject_Reason :=
        Malformed_Package;

   end record;


   --------------------------------------------------
   -- BOOT STATE
   --------------------------------------------------

   type Slot_Record is record

      Version : Firmware_Version :=
        0;

      Status : Slot_Status :=
        Empty;

      Digest : Digest_Type :=
        (others => 0);

   end record;


   type Boot_State is record

      A : Slot_Record;

      B : Slot_Record;

      Active : Slot_Id :=
        Slot_A;

      Highest_Confirmed : Firmware_Version :=
        0;

      Recovery_Mode : Boolean :=
        False;

   end record;


   --------------------------------------------------
   -- MANIFEST PARSER
   --------------------------------------------------

   function Parse_Manifest
     (Data   : Package_Bytes;
      Length : Received_Length)
      return Manifest;


   --------------------------------------------------
   -- SLOT HELPER
   --------------------------------------------------

   function Inactive_Slot
     (S : Boot_State)
      return Slot_Id
   is
     (if S.Active = Slot_A
      then Slot_B
      else Slot_A);


   --------------------------------------------------
   -- ACCEPTANCE POLICY
   --------------------------------------------------

   function Policy_Allows
     (M                 : Manifest;
      Signature_OK      : Boolean;
      Actual_Digest     : Digest_Type;
      Highest_Confirmed : Firmware_Version;
      Expected_Target   : Slot_Id)
      return Boolean
   is
     (M.Parse = Parsed_OK
      and then Signature_OK
      and then M.Device = STM32F746
      and then M.Version > Highest_Confirmed
      and then M.Size > 0
      and then M.Size <= Max_Image_Size
      and then M.Target = Expected_Target
      and then M.Expected_Digest = Actual_Digest);


   procedure Verify_Update
     (M                 : Manifest;
      Signature_OK      : Boolean;
      Actual_Digest     : Digest_Type;
      Highest_Confirmed : Firmware_Version;
      Expected_Target   : Slot_Id;
      Result            : out Verification_Result)
   with
     Post =>
       (Result.Accepted =
          Policy_Allows
            (M,
             Signature_OK,
             Actual_Digest,
             Highest_Confirmed,
             Expected_Target))
       and then
       (if Result.Accepted then
           Result.Reason = No_Reject
        else
           Result.Reason /= No_Reject);


   --------------------------------------------------
   -- BOOT STATE INITIALIZATION
   --------------------------------------------------

   procedure Initialize
     (S               : out Boot_State;
      Initial_Version : Firmware_Version;
      Initial_Digest  : Digest_Type)
   with
     Post =>
       S.Active = Slot_A
       and then
       S.A.Status = Confirmed
       and then
       S.A.Version = Initial_Version
       and then
       S.A.Digest = Initial_Digest
       and then
       S.B.Status = Empty
       and then
       S.Highest_Confirmed = Initial_Version
       and then
       not S.Recovery_Mode;


   --------------------------------------------------
   -- UPDATE INSTALLATION
   --------------------------------------------------

   procedure Begin_Install
     (S             : in out Boot_State;
      M             : Manifest;
      Actual_Digest : Digest_Type)
   with
     Pre =>
       not S.Recovery_Mode
       and then M.Parse = Parsed_OK
       and then M.Target = Inactive_Slot (S);


   procedure Finish_Install
     (S : in out Boot_State)
   with
     Pre =>
       (if S.Active = Slot_A then
           S.B.Status = Writing
        else
           S.A.Status = Writing);


   --------------------------------------------------
   -- TRIAL BOOT
   --------------------------------------------------

   procedure Start_Trial
     (S : in out Boot_State)
   with
     Pre =>
       not S.Recovery_Mode
       and then
       (if S.Active = Slot_A then
           S.B.Status = Verified
        else
           S.A.Status = Verified);


   procedure Report_Trial_Result
     (S       : in out Boot_State;
      Success : Boolean)
   with
     Pre =>
       not S.Recovery_Mode
       and then
       (if S.Active = Slot_A then
           S.A.Status = Trial
        else
           S.B.Status = Trial);


   --------------------------------------------------
   -- RESET / POWER LOSS RECOVERY
   --------------------------------------------------

   procedure Recover_After_Reset
     (S : in out Boot_State);

end Secure_Boot;