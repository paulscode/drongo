package com.sparrowwallet.drongo.psbt;

import com.sparrowwallet.drongo.KeyDerivation;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.crypto.ECKey;
import com.sparrowwallet.drongo.protocol.*;
import com.sparrowwallet.drongo.silentpayments.SilentPaymentsDLEQProof;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.Collectors;

import static com.sparrowwallet.drongo.protocol.ScriptType.*;
import static com.sparrowwallet.drongo.protocol.TransactionSignature.Type.*;
import static com.sparrowwallet.drongo.psbt.PSBTEntry.*;

public class PSBTInput {
    public static final byte PSBT_IN_NON_WITNESS_UTXO = 0x00;
    public static final byte PSBT_IN_WITNESS_UTXO = 0x01;
    public static final byte PSBT_IN_PARTIAL_SIG = 0x02;
    public static final byte PSBT_IN_SIGHASH_TYPE = 0x03;
    public static final byte PSBT_IN_REDEEM_SCRIPT = 0x04;
    public static final byte PSBT_IN_WITNESS_SCRIPT = 0x05;
    public static final byte PSBT_IN_BIP32_DERIVATION = 0x06;
    public static final byte PSBT_IN_FINAL_SCRIPTSIG = 0x07;
    public static final byte PSBT_IN_FINAL_SCRIPTWITNESS = 0x08;
    public static final byte PSBT_IN_POR_COMMITMENT = 0x09;
    public static final byte PSBT_IN_RIPEMD160 = 0x0a;
    public static final byte PSBT_IN_SHA256 = 0x0b;
    public static final byte PSBT_IN_HASH160 = 0x0c;
    public static final byte PSBT_IN_HASH256 = 0x0d;
    public static final byte PSBT_IN_PREVIOUS_TXID = 0x0e;
    public static final byte PSBT_IN_OUTPUT_INDEX = 0x0f;
    public static final byte PSBT_IN_SEQUENCE = 0x10;
    public static final byte PSBT_IN_REQUIRED_TIME_LOCKTIME = 0x11;
    public static final byte PSBT_IN_REQUIRED_HEIGHT_LOCKTIME = 0x12;
    public static final byte PSBT_IN_TAP_KEY_SIG = 0x13;
    public static final byte PSBT_IN_TAP_SCRIPT_SIG = 0x14;
    public static final byte PSBT_IN_TAP_BIP32_DERIVATION = 0x16;
    public static final byte PSBT_IN_TAP_INTERNAL_KEY = 0x17;
    public static final byte PSBT_IN_SP_ECDH_SHARE = 0x1d;
    public static final byte PSBT_IN_SP_DLEQ = 0x1e;
    public static final byte PSBT_IN_SP_SPEND_BIP32_DERIVATION = 0x1f;
    public static final byte PSBT_IN_SP_TWEAK = 0x20;
    public static final byte PSBT_IN_PROPRIETARY = (byte)0xfc;

    private final PSBT psbt;
    private Transaction nonWitnessUtxo;
    private TransactionOutput witnessUtxo;
    private final Map<ECKey, TransactionSignature> partialSignatures = new LinkedHashMap<>();
    private SigHash sigHash;
    private Script redeemScript;
    private Script witnessScript;
    private final Map<ECKey, KeyDerivation> derivedPublicKeys = new LinkedHashMap<>();
    private Script finalScriptSig;
    private TransactionWitness finalScriptWitness;
    private String porCommitment;
    private byte[] ripeMd160Preimage;
    private byte[] sha256Preimage;
    private byte[] hash160Preimage;
    private byte[] hash256Preimage;
    private final Map<String, String> proprietary = new LinkedHashMap<>();

    /**
     * Taproot script path signatures, keyed by the x only public key and leaf hash they were made for, as hex.
     *
     * Not verified here, since PSBT_IN_TAP_LEAF_SCRIPT is not parsed. Kept so that a PSBT is read faithfully: dropped at
     * parse, an input carrying only these looked unsigned, and a combine lost them on the way back out. Held as hex like
     * the proprietary entries, so a combiner hands back exactly what it was given. After Shrike's 065a256.
     */
    private final Map<String, String> tapScriptSignatures = new LinkedHashMap<>();
    private TransactionSignature tapKeyPathSignature;
    private Map<ECKey, Map<KeyDerivation, List<Sha256Hash>>> tapDerivedPublicKeys = new LinkedHashMap<>();
    private ECKey tapInternalKey;

    //PSBTv2-only fields
    private Sha256Hash prevTxid;
    private Long prevIndex;
    private Long sequence;
    private Long requiredTimeLocktime;
    private Long requiredHeightLocktime;
    private final Map<ECKey, ECKey> silentPaymentsEcdhShares = new LinkedHashMap<>();
    private final Map<ECKey, SilentPaymentsDLEQProof> silentPaymentsDLEQProofs = new LinkedHashMap<>();
    private final Map<ECKey, KeyDerivation> silentPaymentsSpendDerivations = new LinkedHashMap<>();
    private byte[] silentPaymentsTweak;

    private int index;

    private static final Logger log = LoggerFactory.getLogger(PSBTInput.class);

    PSBTInput(PSBT psbt, int index) {
        this.psbt = psbt;
        this.index = index;
    }

    PSBTInput(PSBT psbt, ScriptType scriptType, int index, Transaction utxo, int utxoIndex, Long sequence, Script redeemScript, Script witnessScript,
              Map<ECKey, KeyDerivation> derivedPublicKeys, Map<String, String> proprietary, ECKey tapInternalKey, boolean alwaysAddNonWitnessTx, byte[] silentPaymentsTweak, Map<ECKey, KeyDerivation> silentPaymentsSpendDerivations) {
        this(psbt, index);

        if(Arrays.asList(ScriptType.WITNESS_TYPES).contains(scriptType)) {
            this.witnessUtxo = utxo.getOutputs().get(utxoIndex);
        } else {
            this.nonWitnessUtxo = utxo;
        }

        if(alwaysAddNonWitnessTx) {
            //Add non-witness UTXO to segwit v0 types to handle Trezor, Bitbox and Ledger requirements
            this.nonWitnessUtxo = utxo;
        }

        this.redeemScript = redeemScript;
        this.witnessScript = witnessScript;

        if(scriptType != P2TR) {
            this.derivedPublicKeys.putAll(derivedPublicKeys);
        }

        this.proprietary.putAll(proprietary);

        this.tapInternalKey = tapInternalKey == null ? null : ECKey.fromPublicOnly(tapInternalKey.getPubKeyXCoord());

        if(tapInternalKey != null && !derivedPublicKeys.values().isEmpty()) {
            KeyDerivation tapKeyDerivation = derivedPublicKeys.values().iterator().next();
            tapDerivedPublicKeys.put(this.tapInternalKey, Map.of(tapKeyDerivation, Collections.emptyList()));
        }

        this.sigHash = (scriptType == P2TR ? SigHash.DEFAULT : SigHash.ALL);

        //Populate PSBTv2 fields if parent PSBT is v2
        if(psbt.getPsbtVersion() >= 2) {
            this.prevTxid = utxo.getTxId();
            this.prevIndex = (long)utxoIndex;
            this.sequence = sequence;
        }

        this.silentPaymentsTweak = silentPaymentsTweak;
        this.silentPaymentsSpendDerivations.putAll(silentPaymentsSpendDerivations);
    }

    PSBTInput(PSBT psbt, List<PSBTEntry> inputEntries, int index) throws PSBTParseException {
        this(psbt, index);
        List<PSBTEntry> sortedEntries = new ArrayList<>(inputEntries);
        sortedEntries.sort((o1, o2) -> {
            int found1 = o1.getKeyType() == PSBT_IN_PREVIOUS_TXID || o1.getKeyType() == PSBT_IN_OUTPUT_INDEX ? 1 : 0;
            int found2 = o2.getKeyType() == PSBT_IN_PREVIOUS_TXID || o2.getKeyType() == PSBT_IN_OUTPUT_INDEX ? 1 : 0;
            return found2 - found1;
        });

        for(PSBTEntry entry : sortedEntries) {
            switch((byte)entry.getKeyType()) {
                case PSBT_IN_NON_WITNESS_UTXO:
                    entry.checkOneByteKey();
                    Transaction nonWitnessTx = new Transaction(entry.getData());
                    nonWitnessTx.verify();
                    Sha256Hash inputHash = nonWitnessTx.calculateTxId(false);
                    Sha256Hash outpointHash = getPrevTxid();
                    if(outpointHash == null) {
                        throw new PSBTParseException("Outpoint hash not present for input " + index);
                    }
                    if(!outpointHash.equals(inputHash)) {
                        throw new PSBTParseException("Hash of provided non witness utxo transaction " + inputHash + " does not match transaction input outpoint hash " + outpointHash + " at index " + index);
                    }
                    this.nonWitnessUtxo = nonWitnessTx;
                    log.debug("Found input non witness utxo with txid: " + nonWitnessTx.getTxId() + " version " + nonWitnessTx.getVersion() + " size " + nonWitnessTx.getMessageSize() + " locktime " + nonWitnessTx.getLocktime());
                    for(TransactionInput input : nonWitnessTx.getInputs()) {
                        log.debug(" Transaction input references txid: " + input.getOutpoint().getHash() + " vout " + input.getOutpoint().getIndex() + " with script " + input.getScriptSig());
                    }
                    for(TransactionOutput output : nonWitnessTx.getOutputs()) {
                        log.debug(" Transaction output value: " + output.getValue() + (output.getScript().getToAddress() != null ? " to address " + output.getScript().getToAddress() : "") + " with script hex " + Utils.bytesToHex(output.getScript().getProgram()) + " to script " + output.getScript());
                    }
                    break;
                case PSBT_IN_WITNESS_UTXO:
                    entry.checkOneByteKey();
                    TransactionOutput witnessTxOutput = new TransactionOutput(null, entry.getData(), 0);
                    if(witnessTxOutput.getValue() < 0 || witnessTxOutput.getValue() > Transaction.MAX_SATOSHIS) {
                        throw new PSBTParseException("Witness UTXO amount is out of range: " + witnessTxOutput.getValue());
                    }
                    if(!P2SH.isScriptType(witnessTxOutput.getScript()) && !P2WPKH.isScriptType(witnessTxOutput.getScript()) && !P2WSH.isScriptType(witnessTxOutput.getScript()) && !P2TR.isScriptType(witnessTxOutput.getScript())) {
                        throw new PSBTParseException("Witness UTXO provided for non-witness or unknown input");
                    }
                    this.witnessUtxo = witnessTxOutput;
                    try {
                        log.debug("Found input witness utxo amount " + witnessTxOutput.getValue() + " script hex " + Utils.bytesToHex(witnessTxOutput.getScript().getProgram()) + " script " + witnessTxOutput.getScript() + " addresses " + Arrays.asList(witnessTxOutput.getScript().getToAddresses()));
                    } catch(NonStandardScriptException e) {
                        log.error("Unknown script type", e);
                    }
                    break;
                case PSBT_IN_PARTIAL_SIG:
                    entry.checkOneBytePlusPubKey();
                    ECKey sigPublicKey = ECKey.fromPublicOnly(entry.getKeyData());
                    if(entry.getData().length == 64 || entry.getData().length == 65) {
                        log.error("Schnorr signature provided as ECDSA partial signature, ignoring");
                        break;
                    }
                    //TODO: Verify signature
                    TransactionSignature signature = TransactionSignature.decodeFromBitcoin(ECDSA, entry.getData(), true);
                    this.partialSignatures.put(sigPublicKey, signature);
                    log.debug("Found input partial signature with public key " + sigPublicKey + " signature " + Utils.bytesToHex(entry.getData()));
                    break;
                case PSBT_IN_SIGHASH_TYPE:
                    entry.checkOneByteKey();
                    if(entry.getData().length != 4) {
                        throw new PSBTParseException("PSBT input sighash type must be 4 bytes");
                    }
                    long sighashType = Utils.readUint32(entry.getData(), 0);
                    SigHash sigHash;
                    try {
                        sigHash = SigHash.fromByte((byte)sighashType);
                    } catch(IllegalArgumentException e) {
                        //Consensus accepts any byte for bare, P2SH and segwit v0, so a PSBT can legitimately
                        //declare a type this enum does not model. Report it as a parse failure rather than
                        //letting an unchecked exception escape a constructor that declares PSBTParseException.
                        throw new PSBTParseException("Input " + index + " declares unsupported sighash type 0x" + Long.toHexString(sighashType));
                    }
                    this.sigHash = sigHash;
                    log.debug("Found input sighash_type " + sigHash.toString());
                    break;
                case PSBT_IN_REDEEM_SCRIPT:
                    entry.checkOneByteKey();
                    Script redeemScript = new Script(entry.getData());
                    this.redeemScript = redeemScript;
                    log.debug("Found input redeem script hex " + Utils.bytesToHex(redeemScript.getProgram()) + " script " + redeemScript);
                    break;
                case PSBT_IN_WITNESS_SCRIPT:
                    entry.checkOneByteKey();
                    Script witnessScript = new Script(entry.getData());
                    this.witnessScript = witnessScript;
                    log.debug("Found input witness script hex " + Utils.bytesToHex(witnessScript.getProgram()) + " script " + witnessScript);
                    break;
                case PSBT_IN_BIP32_DERIVATION:
                    entry.checkOneBytePlusPubKey();
                    ECKey derivedPublicKey = ECKey.fromPublicOnly(entry.getKeyData());
                    KeyDerivation keyDerivation = parseKeyDerivation(entry.getData());
                    this.derivedPublicKeys.put(derivedPublicKey, keyDerivation);
                    log.debug("Found input bip32_derivation with master fingerprint " + keyDerivation.getMasterFingerprint() + " at path " + keyDerivation.getDerivationPath() + " public key " + derivedPublicKey);
                    break;
                case PSBT_IN_FINAL_SCRIPTSIG:
                    entry.checkOneByteKey();
                    Script finalScriptSig = new Script(entry.getData());
                    this.finalScriptSig = finalScriptSig;
                    log.debug("Found input final scriptSig script hex " + Utils.bytesToHex(finalScriptSig.getProgram()) + " script " + finalScriptSig.toString());
                    break;
                case PSBT_IN_FINAL_SCRIPTWITNESS:
                    entry.checkOneByteKey();
                    TransactionWitness finalScriptWitness = new TransactionWitness(null, entry.getData(), 0);
                    this.finalScriptWitness = finalScriptWitness;
                    log.debug("Found input final scriptWitness " + finalScriptWitness.toString());
                    break;
                case PSBT_IN_POR_COMMITMENT:
                    entry.checkOneByteKey();
                    String porMessage = new String(entry.getData(), StandardCharsets.UTF_8);
                    this.porCommitment = porMessage;
                    log.debug("Found input POR commitment message " + porMessage);
                    break;
                case PSBT_IN_RIPEMD160:
                    entry.checkOneBytePlusRipe160Key();
                    if(!Arrays.equals(entry.getKeyData(), Ripemd160.getHash(entry.getData()))) {
                        throw new PSBTParseException("Hash of PSBT_IN_RIPEMD160 preimage did not match provided hash " + Utils.bytesToHex(entry.getKeyData()) + " " + Utils.bytesToHex(entry.getData()));
                    }
                    this.ripeMd160Preimage = entry.getData();
                    log.debug("Found input RIPEMD160 preimage " + Utils.bytesToHex(entry.getData()));
                    break;
                case PSBT_IN_SHA256:
                    entry.checkOneBytePlusSha256Key();
                    if(!Arrays.equals(entry.getKeyData(), Sha256Hash.hash(entry.getData()))) {
                        throw new PSBTParseException("Hash of PSBT_IN_SHA256 preimage did not match provided hash " + Utils.bytesToHex(entry.getKeyData()) + " " + Utils.bytesToHex(entry.getData()));
                    }
                    this.sha256Preimage = entry.getData();
                    log.debug("Found input SHA256 preimage " + Utils.bytesToHex(entry.getData()));
                    break;
                case PSBT_IN_HASH160:
                    entry.checkOneBytePlusRipe160Key();
                    if(!Arrays.equals(entry.getKeyData(), Utils.sha256hash160(entry.getData()))) {
                        throw new PSBTParseException("Hash of PSBT_IN_HASH160 preimage did not match provided hash " + Utils.bytesToHex(entry.getKeyData()) + " " + Utils.bytesToHex(entry.getData()));
                    }
                    this.hash160Preimage = entry.getData();
                    log.debug("Found input HASH160 preimage " + Utils.bytesToHex(entry.getData()));
                    break;
                case PSBT_IN_HASH256:
                    entry.checkOneBytePlusSha256Key();
                    if(!Arrays.equals(entry.getKeyData(), Sha256Hash.hashTwice(entry.getData()))) {
                        throw new PSBTParseException("Hash of PSBT_IN_HASH256 preimage did not match provided hash " + Utils.bytesToHex(entry.getKeyData()) + " " + Utils.bytesToHex(entry.getData()));
                    }
                    this.hash256Preimage = entry.getData();
                    log.debug("Found input HASH256 preimage " + Utils.bytesToHex(entry.getData()));
                    break;
                case PSBT_IN_PREVIOUS_TXID:
                    entry.checkOneByteKey();
                    this.prevTxid = Sha256Hash.wrap(Utils.reverseBytes(entry.getData()));
                    log.debug("Found input previous txid " + Utils.bytesToHex(entry.getData()));
                    break;
                case PSBT_IN_OUTPUT_INDEX:
                    entry.checkOneByteKey();
                    if(entry.getData().length != 4) {
                        throw new PSBTParseException("PSBT input output index must be 4 bytes");
                    }
                    this.prevIndex = Utils.readUint32(entry.getData(), 0);
                    log.debug("Found input previous output index " + this.prevIndex);
                    break;
                case PSBT_IN_SEQUENCE:
                    entry.checkOneByteKey();
                    if(entry.getData().length != 4) {
                        throw new PSBTParseException("PSBT input sequence must be 4 bytes");
                    }
                    this.sequence = Utils.readUint32(entry.getData(), 0);
                    log.debug("Found input sequence " + this.sequence);
                    break;
                case PSBT_IN_REQUIRED_TIME_LOCKTIME:
                    entry.checkOneByteKey();
                    if(entry.getData().length != 4) {
                        throw new PSBTParseException("PSBT input required time locktime must be 4 bytes");
                    }
                    long requiredTimeLocktime = Utils.readUint32(entry.getData(), 0);
                    if(requiredTimeLocktime < 500000000) {
                        throw new PSBTParseException("Required time locktime is less than 500000000");
                    }
                    this.requiredTimeLocktime = requiredTimeLocktime;
                    log.debug("Found input required time locktime " + this.requiredTimeLocktime);
                    break;
                case PSBT_IN_REQUIRED_HEIGHT_LOCKTIME:
                    entry.checkOneByteKey();
                    if(entry.getData().length != 4) {
                        throw new PSBTParseException("PSBT input required height locktime must be 4 bytes");
                    }
                    long requiredHeightLocktime = Utils.readUint32(entry.getData(), 0);
                    if(requiredHeightLocktime >= 500000000) {
                        throw new PSBTParseException("Required time locktime is greater than or equal to 500000000");
                    }
                    this.requiredHeightLocktime = requiredHeightLocktime;
                    log.debug("Found input required height locktime " + this.requiredHeightLocktime);
                    break;
                case PSBT_IN_SP_ECDH_SHARE:
                    entry.checkOneBytePlusPubKey();
                    if(entry.getData().length != 33) {
                        throw new PSBTParseException("PSBT input silent payments ECDH share data must be 33 bytes");
                    }
                    ECKey inputScanKey = ECKey.fromPublicOnly(entry.getKeyData());
                    ECKey inputEcdhShare = ECKey.fromPublicOnly(entry.getData());
                    this.silentPaymentsEcdhShares.put(inputScanKey, inputEcdhShare);
                    log.debug("Found input silent payments ECDH share for scan key: " + Utils.bytesToHex(entry.getKeyData()));
                    break;
                case PSBT_IN_SP_DLEQ:
                    entry.checkOneBytePlusPubKey();
                    if(entry.getData().length != 64) {
                        throw new PSBTParseException("PSBT input silent payments DLEQ proof data must be 64 bytes");
                    }
                    ECKey inputProofScanKey = ECKey.fromPublicOnly(entry.getKeyData());
                    SilentPaymentsDLEQProof inputDleqProof = SilentPaymentsDLEQProof.fromBytes(entry.getData());
                    this.silentPaymentsDLEQProofs.put(inputProofScanKey, inputDleqProof);
                    log.debug("Found input silent payments DLEQ proof for scan key: " + Utils.bytesToHex(entry.getKeyData()));
                    break;
                case PSBT_IN_SP_SPEND_BIP32_DERIVATION:
                    entry.checkOneBytePlusPubKey();
                    ECKey spSpendPubKey = ECKey.fromPublicOnly(entry.getKeyData());
                    KeyDerivation spSpendKeyDerivation = PSBTEntry.parseKeyDerivation(entry.getData());
                    this.silentPaymentsSpendDerivations.put(spSpendPubKey, spSpendKeyDerivation);
                    log.debug("Found input silent payments BIP32 derivation for spend key: " + Utils.bytesToHex(entry.getKeyData()));
                    break;
                case PSBT_IN_SP_TWEAK:
                    entry.checkOneByteKey();
                    if(entry.getData().length != 32) {
                        throw new PSBTParseException("PSBT input silent payments tweak must be 32 bytes");
                    }
                    this.silentPaymentsTweak = entry.getData();
                    log.debug("Found input silent payments tweak");
                    break;
                case PSBT_IN_PROPRIETARY:
                    entry.checkOneBytePlusKeyData();
                    this.proprietary.put(Utils.bytesToHex(entry.getKeyData()), Utils.bytesToHex(entry.getData()));
                    log.debug("Found proprietary input " + Utils.bytesToHex(entry.getKeyData()) + ": " + Utils.bytesToHex(entry.getData()));
                    break;
                case PSBT_IN_TAP_SCRIPT_SIG:
                    if(entry.getKeyData() == null || entry.getKeyData().length != 64) {
                        throw new PSBTParseException("PSBT key type must be one byte plus x only pub key plus leaf hash");
                    }
                    if(entry.getData() == null || (entry.getData().length != 64 && entry.getData().length != 65)) {
                        throw new PSBTParseException("PSBT taproot script path signature must be 64 or 65 bytes");
                    }
                    this.tapScriptSignatures.put(Utils.bytesToHex(entry.getKeyData()), Utils.bytesToHex(entry.getData()));
                    log.debug("Found input taproot script path signature " + Utils.bytesToHex(entry.getData()));
                    break;
                case PSBT_IN_TAP_KEY_SIG:
                    entry.checkOneByteKey();
                    this.tapKeyPathSignature = TransactionSignature.decodeFromBitcoin(SCHNORR, entry.getData(), true);
                    log.debug("Found input taproot key path signature " + Utils.bytesToHex(entry.getData()));
                    break;
                case PSBT_IN_TAP_BIP32_DERIVATION:
                    entry.checkOneBytePlusXOnlyPubKey();
                    ECKey tapPublicKey = ECKey.fromPublicOnly(entry.getKeyData());
                    Map<KeyDerivation, List<Sha256Hash>> tapKeyDerivations = parseTaprootKeyDerivation(entry.getData());
                    if(tapKeyDerivations.isEmpty()) {
                        log.warn("PSBT provided an invalid input taproot key derivation");
                    } else {
                        this.tapDerivedPublicKeys.put(tapPublicKey, tapKeyDerivations);
                        for(KeyDerivation tapKeyDerivation : tapKeyDerivations.keySet()) {
                            log.debug("Found input taproot key derivation for key " + Utils.bytesToHex(entry.getKeyData()) + " with master fingerprint " + tapKeyDerivation.getMasterFingerprint() + " at path " + tapKeyDerivation.getDerivationPath());
                        }
                    }
                    break;
                case PSBT_IN_TAP_INTERNAL_KEY:
                    entry.checkOneByteKey();
                    this.tapInternalKey = ECKey.fromPublicOnly(entry.getData());
                    log.debug("Found input taproot internal key " + Utils.bytesToHex(entry.getData()));
                    break;
                default:
                    log.warn("PSBT input not recognized key type: " + entry.getKeyType());
            }
        }

        verifyUtxo();
    }

    /**
     * Verifies the utxo of this input is internally consistent, and that any provided redeem and witness scripts match it.
     * Only the non witness utxo is verified against the outpoint txid, so a witness utxo can only be relied on where the
     * sighash commits to the input amount - that is, where the input is a witness type.
     *
     * @throws PSBTParseException if the utxo, redeem script or witness script provided for this input are inconsistent
     */
    void verifyUtxo() throws PSBTParseException {
        //Any provided outpoint index must be present in the non witness utxo transaction, which is verified against the outpoint txid
        TransactionOutput nonWitnessUtxoOutput = getNonWitnessUtxoOutput();
        if(nonWitnessUtxo != null && getPrevIndex() != null && nonWitnessUtxoOutput == null) {
            throw new PSBTParseException("Non witness utxo transaction has no output at index " + getPrevIndex() + " for input " + index);
        }

        if(witnessUtxo != null && nonWitnessUtxoOutput != null
                && (witnessUtxo.getValue() != nonWitnessUtxoOutput.getValue() || !Arrays.equals(witnessUtxo.getScript().getProgram(), nonWitnessUtxoOutput.getScript().getProgram()))) {
            throw new PSBTParseException("Witness utxo of " + witnessUtxo.getValue() + " sats does not match the non witness utxo output of " + nonWitnessUtxoOutput.getValue() + " sats for input " + index);
        }

        //Witness utxos should only be provided for P2SH-P2WPKH or P2SH-P2WSH, as the legacy sighash does not commit to the input amount
        //A witness utxo that matches the txid verified non witness utxo output is redundant but harmless
        if(witnessUtxo != null && nonWitnessUtxoOutput == null && P2SH.isScriptType(witnessUtxo.getScript())) {
            Script nestedScript = redeemScript != null ? redeemScript : (finalScriptSig != null ? finalScriptSig.getFirstNestedScript() : null);
            if(nestedScript == null || (!P2WPKH.isScriptType(nestedScript) && !P2WSH.isScriptType(nestedScript))) {
                throw new PSBTParseException("Witness utxo provided for input " + index + " but redeem script is not P2WPKH or P2WSH");
            }
        }

        Script scriptPubKey = nonWitnessUtxoOutput != null ? nonWitnessUtxoOutput.getScript() : (witnessUtxo != null ? witnessUtxo.getScript() : null);

        if(redeemScript != null) {
            if(scriptPubKey == null) {
                log.warn("PSBT provided a redeem script for a transaction output that was not provided");
            } else if(!P2SH.isScriptType(scriptPubKey)) {
                throw new PSBTParseException("PSBT provided a redeem script for a transaction output that does not need one");
            } else if(!Arrays.equals(Utils.sha256hash160(redeemScript.getProgram()), scriptPubKey.getPubKeyHash())) {
                throw new PSBTParseException("Redeem script hash does not match transaction output script pubkey hash " + Utils.bytesToHex(scriptPubKey.getPubKeyHash()));
            }
        }

        if(witnessScript != null) {
            byte[] pubKeyHash = null;
            if(redeemScript != null && P2WSH.isScriptType(redeemScript)) { //P2SH-P2WSH
                pubKeyHash = redeemScript.getPubKeyHash();
            } else if(scriptPubKey != null && P2WSH.isScriptType(scriptPubKey)) { //P2WSH
                pubKeyHash = scriptPubKey.getPubKeyHash();
            }
            if(pubKeyHash == null) {
                log.warn("Witness script provided without P2WSH witness utxo or P2SH redeem script");
            } else if(!Arrays.equals(Sha256Hash.hash(witnessScript.getProgram()), pubKeyHash)) {
                throw new PSBTParseException("Witness script hash does not match provided pay to script hash " + Utils.bytesToHex(pubKeyHash));
            }
        }
    }

    private TransactionOutput getNonWitnessUtxoOutput() {
        Long prevIndex = getPrevIndex();
        if(nonWitnessUtxo == null || prevIndex == null || prevIndex < 0 || prevIndex >= nonWitnessUtxo.getOutputs().size()) {
            return null;
        }

        return nonWitnessUtxo.getOutputs().get(prevIndex.intValue());
    }

    public List<PSBTEntry> getInputEntries(int psbtVersion) {
        List<PSBTEntry> entries = new ArrayList<>();

        if(nonWitnessUtxo != null) {
            //Serialize all nonWitnessUtxo fields without witness data (pre-Segwit serialization) to reduce PSBT size
            entries.add(populateEntry(PSBT_IN_NON_WITNESS_UTXO, null, nonWitnessUtxo.bitcoinSerialize(false)));
        }

        if(witnessUtxo != null) {
            entries.add(populateEntry(PSBT_IN_WITNESS_UTXO, null, witnessUtxo.bitcoinSerialize()));
        }

        for(Map.Entry<ECKey, TransactionSignature> entry : partialSignatures.entrySet()) {
            entries.add(populateEntry(PSBT_IN_PARTIAL_SIG, entry.getKey().getPubKey(), entry.getValue().encodeToBitcoin()));
        }

        if(sigHash != null) {
            byte[] sigHashBytes = new byte[4];
            Utils.uint32ToByteArrayLE(sigHash.intValue(), sigHashBytes, 0);
            entries.add(populateEntry(PSBT_IN_SIGHASH_TYPE, null, sigHashBytes));
        }

        if(redeemScript != null) {
            entries.add(populateEntry(PSBT_IN_REDEEM_SCRIPT, null, redeemScript.getProgram()));
        }

        if(witnessScript != null) {
            entries.add(populateEntry(PSBT_IN_WITNESS_SCRIPT, null, witnessScript.getProgram()));
        }

        for(Map.Entry<ECKey, KeyDerivation> entry : derivedPublicKeys.entrySet()) {
            entries.add(populateEntry(PSBT_IN_BIP32_DERIVATION, entry.getKey().getPubKey(), serializeKeyDerivation(entry.getValue())));
        }

        if(finalScriptSig != null) {
            entries.add(populateEntry(PSBT_IN_FINAL_SCRIPTSIG, null, finalScriptSig.getProgram()));
        }

        if(finalScriptWitness != null) {
            entries.add(populateEntry(PSBT_IN_FINAL_SCRIPTWITNESS, null, finalScriptWitness.toByteArray()));
        }

        if(porCommitment != null) {
            entries.add(populateEntry(PSBT_IN_POR_COMMITMENT, null, porCommitment.getBytes(StandardCharsets.UTF_8)));
        }

        if(psbtVersion >= 2) {
            if(prevTxid != null) {
                entries.add(populateEntry(PSBT_IN_PREVIOUS_TXID, null, Utils.reverseBytes(prevTxid.getBytes())));
            }
            if(prevIndex != null) {
                byte[] prevIndexBytes = new byte[4];
                Utils.uint32ToByteArrayLE(prevIndex, prevIndexBytes, 0);
                entries.add(populateEntry(PSBT_IN_OUTPUT_INDEX, null, prevIndexBytes));
            }
            if(sequence != null) {
                byte[] sequenceBytes = new byte[4];
                Utils.uint32ToByteArrayLE(sequence, sequenceBytes, 0);
                entries.add(populateEntry(PSBT_IN_SEQUENCE, null, sequenceBytes));
            }
            if(requiredTimeLocktime != null) {
                byte[] requiredTimeLocktimeBytes = new byte[4];
                Utils.uint32ToByteArrayLE(requiredTimeLocktime, requiredTimeLocktimeBytes, 0);
                entries.add(populateEntry(PSBT_IN_REQUIRED_TIME_LOCKTIME, null, requiredTimeLocktimeBytes));
            }
            if(requiredHeightLocktime != null) {
                byte[] requiredHeightLocktimeBytes = new byte[4];
                Utils.uint32ToByteArrayLE(requiredHeightLocktime, requiredHeightLocktimeBytes, 0);
                entries.add(populateEntry(PSBT_IN_REQUIRED_HEIGHT_LOCKTIME, null, requiredHeightLocktimeBytes));
            }
            for(Map.Entry<ECKey, ECKey> entry : silentPaymentsEcdhShares.entrySet()) {
                entries.add(populateEntry(PSBT_IN_SP_ECDH_SHARE, entry.getKey().getPubKey(), entry.getValue().getPubKey()));
            }
            for(Map.Entry<ECKey, SilentPaymentsDLEQProof> entry : silentPaymentsDLEQProofs.entrySet()) {
                entries.add(populateEntry(PSBT_IN_SP_DLEQ, entry.getKey().getPubKey(), entry.getValue().getBytes()));
            }
            for(Map.Entry<ECKey, KeyDerivation> entry : silentPaymentsSpendDerivations.entrySet()) {
                entries.add(populateEntry(PSBT_IN_SP_SPEND_BIP32_DERIVATION, entry.getKey().getPubKey(), serializeKeyDerivation(entry.getValue())));
            }
            if(silentPaymentsTweak != null) {
                entries.add(populateEntry(PSBT_IN_SP_TWEAK, null, silentPaymentsTweak));
            }
        }

        for(Map.Entry<String, String> entry : proprietary.entrySet()) {
            entries.add(populateEntry(PSBT_IN_PROPRIETARY, Utils.hexToBytes(entry.getKey()), Utils.hexToBytes(entry.getValue())));
        }

        if(tapKeyPathSignature != null) {
            entries.add(populateEntry(PSBT_IN_TAP_KEY_SIG, null, tapKeyPathSignature.encodeToBitcoin()));
        }

        for(Map.Entry<String, String> entry : tapScriptSignatures.entrySet()) {
            entries.add(populateEntry(PSBT_IN_TAP_SCRIPT_SIG, Utils.hexToBytes(entry.getKey()), Utils.hexToBytes(entry.getValue())));
        }

        for(Map.Entry<ECKey, Map<KeyDerivation, List<Sha256Hash>>> entry : tapDerivedPublicKeys.entrySet()) {
            if(!entry.getValue().isEmpty()) {
                entries.add(populateEntry(PSBT_IN_TAP_BIP32_DERIVATION, entry.getKey().getPubKeyXCoord(), serializeTaprootKeyDerivation(Collections.emptyList(), entry.getValue().keySet().iterator().next())));
            }
        }

        if(tapInternalKey != null) {
            entries.add(populateEntry(PSBT_IN_TAP_INTERNAL_KEY, null, tapInternalKey.getPubKeyXCoord()));
        }

        return entries;
    }

    /**
     * The declaration to take from a combine: the incoming output type, with the opt-in this input already decided.
     *
     * Whether to opt in is this wallet's decision, taken from the chain it is following. What comes back from a
     * co-signer is somebody else's PSBT, and letting its byte move that decision hands an outside party control of
     * what this wallet signs.
     *
     * Both directions matter, for different reasons. Clearing the opt-in is the damaging one: a signer that cannot
     * produce it is handed a copy asking for the base type, so the PSBT it returns declares the base type while this
     * one still asks for the opt-in, and adopting that would leave every signer that has not signed yet being asked
     * for the legacy digest, finishing a transaction that was reported as replay protected with none of it. Adding
     * the opt-in is the quieter one: this wallet only declines when it has a reason to, and on a chain that has not
     * reached the activation height the result is a transaction the network will hold and never mine.
     *
     * Any incoming type counts, not only the exact base or unified form of this one. A signer that answers with a
     * different output type than it was handed, a taproot one returning DEFAULT where ALL was asked for being the
     * ordinary case, would otherwise walk straight past a match on the base type.
     *
     * The signatures already gathered are unaffected either way: each names the type it was made over.
     */
    private static SigHash withDecidedOptIn(SigHash current, SigHash incoming) {
        if(current == null) {
            //Nothing declared here, so there is no decision of this wallet's to preserve
            return incoming;
        }

        if(!current.isUnified()) {
            return incoming.withoutUnified();
        }

        //DEFAULT has no output type to carry the bit, so there is no unified form of it to move to
        SigHash unified = incoming.withUnified();
        return unified.isUnified() ? unified : current;
    }

    void combine(PSBTInput psbtInput) {
        if(psbtInput.nonWitnessUtxo != null) {
            nonWitnessUtxo = psbtInput.nonWitnessUtxo;
        }

        if(psbtInput.witnessUtxo != null) {
            witnessUtxo = psbtInput.witnessUtxo;
        }

        partialSignatures.putAll(psbtInput.partialSignatures);

        if(psbtInput.sigHash != null) {
            sigHash = withDecidedOptIn(sigHash, psbtInput.sigHash);
        }

        if(psbtInput.redeemScript != null) {
            redeemScript = psbtInput.redeemScript;
        }

        if(psbtInput.witnessScript != null) {
            witnessScript = psbtInput.witnessScript;
        }

        derivedPublicKeys.putAll(psbtInput.derivedPublicKeys);

        if(psbtInput.porCommitment != null) {
            porCommitment = psbtInput.porCommitment;
        }

        if(psbtInput.ripeMd160Preimage != null) {
            ripeMd160Preimage = psbtInput.ripeMd160Preimage;
        }

        if(psbtInput.sha256Preimage != null) {
            sha256Preimage = psbtInput.sha256Preimage;
        }

        if(psbtInput.hash160Preimage != null) {
            hash160Preimage = psbtInput.hash160Preimage;
        }

        if(psbtInput.hash256Preimage != null) {
            hash256Preimage = psbtInput.hash256Preimage;
        }

        if(psbtInput.prevTxid != null) {
            prevTxid = psbtInput.prevTxid;
        }

        if(psbtInput.prevIndex != null) {
            prevIndex = psbtInput.prevIndex;
        }

        if(psbtInput.sequence != null) {
            sequence = psbtInput.sequence;
        }

        if(psbtInput.requiredTimeLocktime != null) {
            requiredTimeLocktime = psbtInput.requiredTimeLocktime;
        }

        if(psbtInput.requiredHeightLocktime != null) {
            requiredHeightLocktime = psbtInput.requiredHeightLocktime;
        }

        silentPaymentsEcdhShares.putAll(psbtInput.silentPaymentsEcdhShares);
        silentPaymentsDLEQProofs.putAll(psbtInput.silentPaymentsDLEQProofs);

        silentPaymentsSpendDerivations.putAll(psbtInput.silentPaymentsSpendDerivations);

        if(psbtInput.silentPaymentsTweak != null) {
            silentPaymentsTweak = psbtInput.silentPaymentsTweak;
        }

        proprietary.putAll(psbtInput.proprietary);
        tapScriptSignatures.putAll(psbtInput.tapScriptSignatures);

        if(psbtInput.tapKeyPathSignature != null) {
            tapKeyPathSignature = psbtInput.tapKeyPathSignature;
        }

        tapDerivedPublicKeys.putAll(psbtInput.tapDerivedPublicKeys);

        if(psbtInput.tapInternalKey != null) {
            tapInternalKey = psbtInput.tapInternalKey;
        }
    }

    public Transaction getNonWitnessUtxo() {
        return nonWitnessUtxo;
    }

    public void setNonWitnessUtxo(Transaction nonWitnessUtxo) {
        this.nonWitnessUtxo = nonWitnessUtxo;
    }

    public TransactionOutput getWitnessUtxo() {
        return witnessUtxo;
    }

    public void setWitnessUtxo(TransactionOutput witnessUtxo) {
        this.witnessUtxo = witnessUtxo;
    }

    public TransactionSignature getPartialSignature(ECKey publicKey) {
        return partialSignatures.get(publicKey);
    }

    public SigHash getSigHash() {
        return sigHash;
    }

    public void setSigHash(SigHash sigHash) {
        this.sigHash = sigHash;
    }

    public Script getRedeemScript() {
        return redeemScript;
    }

    public void setRedeemScript(Script redeemScript) {
        this.redeemScript = redeemScript;
    }

    public Script getWitnessScript() {
        return witnessScript;
    }

    public void setWitnessScript(Script witnessScript) {
        this.witnessScript = witnessScript;
    }

    public KeyDerivation getKeyDerivation(ECKey publicKey) {
        return derivedPublicKeys.get(publicKey);
    }

    public Script getFinalScriptSig() {
        return finalScriptSig;
    }

    public void setFinalScriptSig(Script finalScriptSig) {
        this.finalScriptSig = finalScriptSig;
    }

    public TransactionWitness getFinalScriptWitness() {
        return finalScriptWitness;
    }

    public void setFinalScriptWitness(TransactionWitness finalScriptWitness) {
        this.finalScriptWitness = finalScriptWitness;
    }

    public String getPorCommitment() {
        return porCommitment;
    }

    public void setPorCommitment(String porCommitment) {
        this.porCommitment = porCommitment;
    }

    public Map<ECKey, TransactionSignature> getPartialSignatures() {
        return partialSignatures;
    }

    public ECKey getKeyForSignature(TransactionSignature signature) {
        for(Map.Entry<ECKey, TransactionSignature> entry : partialSignatures.entrySet()) {
            if(entry.getValue().equals(signature)) {
                return entry.getKey();
            }
        }

        return null;
    }

    public Map<ECKey, KeyDerivation> getDerivedPublicKeys() {
        return derivedPublicKeys;
    }

    public Map<String, String> getProprietary() {
        return proprietary;
    }

    public Map<String, String> getTapScriptSignatures() {
        return Collections.unmodifiableMap(tapScriptSignatures);
    }

    /**
     * The taproot script path signatures decoded, for reading their hash types. Not verified, as the leaf script that
     * would check them is not parsed, so only callers that withhold a claim on what they read should use these. One
     * that does not decode is left out.
     */
    public List<TransactionSignature> getDecodedTapScriptSignatures() {
        List<TransactionSignature> signatures = new ArrayList<>();
        for(String hex : tapScriptSignatures.values()) {
            try {
                signatures.add(TransactionSignature.decodeFromBitcoin(SCHNORR, Utils.hexToBytes(hex), false));
            } catch(Exception e) {
                //Shaped wrong, so it says nothing
            }
        }
        return signatures;
    }

    public TransactionSignature getTapKeyPathSignature() {
        return tapKeyPathSignature;
    }

    public void setTapKeyPathSignature(TransactionSignature tapKeyPathSignature) {
        this.tapKeyPathSignature = tapKeyPathSignature;
    }

    public Map<ECKey, Map<KeyDerivation, List<Sha256Hash>>> getTapDerivedPublicKeys() {
        return tapDerivedPublicKeys;
    }

    public void setTapDerivedPublicKeys(Map<ECKey, Map<KeyDerivation, List<Sha256Hash>>> tapDerivedPublicKeys) {
        this.tapDerivedPublicKeys = tapDerivedPublicKeys;
    }

    public ECKey getTapInternalKey() {
        return tapInternalKey;
    }

    public void setTapInternalKey(ECKey tapInternalKey) {
        this.tapInternalKey = tapInternalKey;
    }

    public boolean isTaproot() {
        return getUtxo() != null && getScriptType() == P2TR;
    }

    public byte[] getRipeMd160Preimage() {
        return ripeMd160Preimage;
    }

    public void setRipeMd160Preimage(byte[] ripeMd160Preimage) {
        this.ripeMd160Preimage = ripeMd160Preimage;
    }

    public byte[] getSha256Preimage() {
        return sha256Preimage;
    }

    public void setSha256Preimage(byte[] sha256Preimage) {
        this.sha256Preimage = sha256Preimage;
    }

    public byte[] getHash160Preimage() {
        return hash160Preimage;
    }

    public void setHash160Preimage(byte[] hash160Preimage) {
        this.hash160Preimage = hash160Preimage;
    }

    public byte[] getHash256Preimage() {
        return hash256Preimage;
    }

    public void setHash256Preimage(byte[] hash256Preimage) {
        this.hash256Preimage = hash256Preimage;
    }

    public Sha256Hash getPrevTxid() {
        if(psbt.getPsbtVersion() >= 2) {
            return prevTxid;
        }

        return getInput().getOutpoint().getHash();
    }

    Sha256Hash prevTxid() {
        return prevTxid;
    }

    public void setPrevTxid(Sha256Hash prevTxid) {
        this.prevTxid = prevTxid;
    }

    public Long getPrevIndex() {
        if(psbt.getPsbtVersion() >= 2) {
            return prevIndex;
        }

        return getInput().getOutpoint().getIndex();
    }

    Long prevIndex() {
        return prevIndex;
    }

    public void setPrevIndex(Long prevIndex) {
        this.prevIndex = prevIndex;
    }

    public Long getSequence() {
        if(psbt.getPsbtVersion() >= 2) {
            return sequence;
        }

        return getInput().getSequenceNumber();
    }

    Long sequence() {
        return sequence;
    }

    public void setSequence(Long sequence) {
        this.sequence = sequence;
    }

    public Long getRequiredTimeLocktime() {
        return requiredTimeLocktime;
    }

    public void setRequiredTimeLocktime(Long requiredTimeLocktime) {
        this.requiredTimeLocktime = requiredTimeLocktime;
    }

    public Long getRequiredHeightLocktime() {
        return requiredHeightLocktime;
    }

    public void setRequiredHeightLocktime(Long requiredHeightLocktime) {
        this.requiredHeightLocktime = requiredHeightLocktime;
    }

    public Map<ECKey, ECKey> getSilentPaymentsEcdhShares() {
        return silentPaymentsEcdhShares;
    }

    public Map<ECKey, SilentPaymentsDLEQProof> getSilentPaymentsDLEQProofs() {
        return silentPaymentsDLEQProofs;
    }

    public Map<ECKey, KeyDerivation> getSilentPaymentsSpendDerivations() {
        return silentPaymentsSpendDerivations;
    }

    public byte[] getSilentPaymentsTweak() {
        return silentPaymentsTweak;
    }

    public void setSilentPaymentsTweak(byte[] silentPaymentsTweak) {
        this.silentPaymentsTweak = silentPaymentsTweak;
    }

    public boolean isSigned() {
        if(getTapKeyPathSignature() != null) {
            return true;
        } else if(!getPartialSignatures().isEmpty()) {
            try {
                //All partial sigs are already verified
                int reqSigs = getSigningScript().getNumRequiredSignatures();
                int sigs = getPartialSignatures().size();
                return sigs >= reqSigs;
            } catch(NonStandardScriptException e) {
                return false;
            }
        } else {
            return isFinalized();
        }
    }

    public Collection<TransactionSignature> getSignatures() {
        if(getFinalScriptWitness() != null) {
            return getFinalScriptWitness().getSignatures();
        } else if(getFinalScriptSig() != null) {
            return getFinalScriptSig().getSignatures();
        } else if(getTapKeyPathSignature() != null) {
            return List.of(getTapKeyPathSignature());
        } else {
            return getPartialSignatures().values();
        }
    }

    private SigHash getDefaultSigHash() {
        if(isTaproot()) {
            return SigHash.DEFAULT;
        }

        return SigHash.ALL;
    }

    public boolean signSilentPayments(ECKey spendPrivateKey) {
        if(getSilentPaymentsTweak() == null || getWitnessUtxo() == null) {
            return false;
        }

        ECKey tweakKey = ECKey.fromPrivate(getSilentPaymentsTweak());
        ECKey tweakedKey = spendPrivateKey.addPrivate(tweakKey);

        if(tweakedKey.hasOddYCoord()) {
            tweakedKey = tweakedKey.negatePrivate();
        }

        ECKey outputKey = ScriptType.P2TR.getPublicKeyFromScript(getWitnessUtxo().getScript());
        if(!Arrays.equals(tweakedKey.getPubKeyXCoord(), outputKey.getPubKeyXCoord())) {
            throw new IllegalStateException("Tweaked spend key does not match output key");
        }

        return sign(tweakedKey);
    }

    public boolean sign(ECKey privKey) {
        return sign(new PSBTInputSigner() {
            @Override
            public TransactionSignature sign(Sha256Hash hash, SigHash sigHash, TransactionSignature.Type signatureType) {
                return privKey.sign(hash, sigHash, signatureType);
            }

            @Override
            public ECKey getPubKey() {
                return ECKey.fromPublicOnly(privKey);
            }
        });
    }

    public boolean sign(PSBTInputSigner psbtInputSigner) {
        SigHash localSigHash = getSigHash();
        if(localSigHash == null) {
            localSigHash = getDefaultSigHash();
        }

        verifySilentPaymentSigHash();

        if(getNonWitnessUtxo() != null || getWitnessUtxo() != null) {
            Script signingScript = getSigningScript();
            if(signingScript != null) {
                //Compare the base type: an opted-in SIGHASH_SINGLE covers no output here either
                SigHash baseSigHash = localSigHash.withoutUnified();
                if((baseSigHash == SigHash.SINGLE || baseSigHash == SigHash.ANYONECANPAY_SINGLE) && index >= psbt.getTransaction().getOutputs().size()) {
                    throw new IllegalStateException("Refusing to sign SIGHASH_SINGLE on input " + index
                            + " with only " + psbt.getTransaction().getOutputs().size() + " output(s) as it would produce a re-broadcastable signature");
                }

                Sha256Hash hash = getHashForSignature(signingScript, localSigHash);
                TransactionSignature.Type type = isTaproot() ? SCHNORR : ECDSA;
                TransactionSignature transactionSignature = psbtInputSigner.sign(hash, localSigHash, type);

                if(type == SCHNORR) {
                    tapKeyPathSignature = transactionSignature;
                } else {
                    ECKey pubKey = psbtInputSigner.getPubKey();
                    getPartialSignatures().put(pubKey, transactionSignature);
                }

                return true;
            }
        }

        return false;
    }

    public void verifySilentPaymentSigHash() {
        //Compare the base type: the unified opt-in commits to every input and every output, which
        //is the property silent payments require, so it is as acceptable here as SIGHASH_ALL.
        SigHash localSigHash = (getSigHash() == null ? getDefaultSigHash() : getSigHash());
        SigHash baseSigHash = localSigHash.withoutUnified();
        if(baseSigHash != SigHash.ALL && baseSigHash != SigHash.DEFAULT && psbt.hasSilentPaymentOutputs()) {
            throw new IllegalStateException("Silent payment outputs require SIGHASH_ALL/DEFAULT signatures. Input at index " + index + " has sighash type: " + localSigHash);
        }
    }

    void verifySigHash() throws PSBTSignatureException {
        verifySigHash(sigHash);
    }

    void verifySigHash(SigHash sigHash) throws PSBTSignatureException {
        //The opt-in bit selects an algorithm, not what the signature covers, so an opted-in type is as
        //safe or unsafe as the type it is built on and has to reach the same warning. Stripped in this
        //overload rather than in the caller above, because the finalized path reads the type off the
        //signature itself, where the bit is still set, and would otherwise walk straight past this gate.
        sigHash = (sigHash == null ? null : sigHash.withoutUnified());

        if(sigHash == null || sigHash == SigHash.ALL || sigHash == SigHash.DEFAULT) {
            return;
        }

        int numOutputs = psbt.getTransaction().getOutputs().size();
        if((sigHash == SigHash.SINGLE || sigHash == SigHash.ANYONECANPAY_SINGLE) && index >= numOutputs) {
            throw new PSBTSignatureException("Input " + index + " requests " + (sigHash == SigHash.ANYONECANPAY_SINGLE ? "SIGHASH_SINGLE | ANYONECANPAY" : "SIGHASH_SINGLE")
                    + ", but the transaction has only " + numOutputs + " output(s), so there is no output at that index. The signature would commit to no outputs at all, and could be re-used on a transaction with completely different outputs.");
        }

        switch(sigHash) {
            case NONE:
                throw new PSBTSignatureException("Input " + index + " requests SIGHASH_NONE. The signature does not commit to any of the outputs, and can be re-used on a transaction with completely different outputs.");
            case ANYONECANPAY_NONE:
                throw new PSBTSignatureException("Input " + index + " requests SIGHASH_NONE | ANYONECANPAY. The signature commits to neither inputs nor outputs and can be re-used in nearly any transaction.");
            case ANYONECANPAY_SINGLE:
                throw new PSBTSignatureException("Input " + index + " requests SIGHASH_SINGLE | ANYONECANPAY. The signature only commits to one output, and other inputs may be added after signing.");
            case SINGLE:
                throw new PSBTSignatureException("Input " + index + " requests SIGHASH_SINGLE. The signature only commits to the output at the same index, allowing other outputs to be added or modified after signing.");
            case ANYONECANPAY_ALL:
                throw new PSBTSignatureException("Input " + index + " requests SIGHASH_ALL | ANYONECANPAY. Other inputs may be added to the transaction after signing, potentially redirecting value through fees.");
            case ANYONECANPAY:
                throw new PSBTSignatureException("Input " + index + " requests a non-standard ANYONECANPAY sighash with no base type. The resulting signature has unpredictable commitment semantics.");
        }
    }

    boolean verifySignatures() throws PSBTSignatureException {
        SigHash localSigHash = getSigHash();
        if(localSigHash == null) {
            localSigHash = getDefaultSigHash();
        }

        if(getNonWitnessUtxo() != null || getWitnessUtxo() != null) {
            Script signingScript = getSigningScript();
            if(signingScript != null) {
                //Each signature is checked under the hash type it carries, not under the one the input
                //declares. The two agree while one wallet builds and signs the whole transaction, and stop
                //agreeing as soon as signatures from more than one source are combined: an opted-in signer
                //and a signer handed the base type commit to different messages, which is the arrangement
                //the opt-in exists to allow. Verifying both against the declaration rejected whichever of
                //them disagreed with it, and rejected the PSBT with it.
                //Bounded to the types this input asks for, though, or checking each signature against its own byte
                //would accept one over a type nobody requested: a signer answering SIGHASH_NONE where ALL was asked for
                //would verify and finalise, and that signature commits to no outputs at all.
                if(isTaproot() && tapKeyPathSignature != null) {
                    requireRequestedType(localSigHash, tapKeyPathSignature.sighashFlags);
                    ECKey outputKey = P2TR.getPublicKeyFromScript(getUtxo().getScript());
                    if(!verifies(outputKey, requireHash(signingScript, tapKeyPathSignature, localSigHash), tapKeyPathSignature)) {
                        throw new PSBTSignatureException("Tweaked internal key does not verify against provided taproot keypath signature");
                    }
                } else {
                    for(ECKey sigPublicKey : getPartialSignatures().keySet()) {
                        TransactionSignature signature = getPartialSignature(sigPublicKey);
                        requireRequestedType(localSigHash, signature.sighashFlags);
                        if(!verifies(sigPublicKey, requireHash(signingScript, signature, localSigHash), signature)) {
                            throw new PSBTSignatureException("Partial signature does not verify against provided public key");
                        }
                    }
                }

                //TODO: Implement Bitcoin Script engine to verify finalScriptSig and finalScriptWitness

                return true;
            }
        }

        return false;
    }

    /**
     * The signatures on this input that a supplied key actually made.
     *
     * <p>Close to {@link #getSigningKeys(Set)}, which upstream has since brought to the same reading:
     * both hash per signature under the type it carries, and both cache that per type. A transaction
     * holding an opted-in signature beside a legacy one commits to two different messages, which is
     * the whole point of an opt-in that is per signer, and hashing once from the declared type loses
     * whichever disagrees with it.
     *
     * <p>What is still separate is the work bound and the refusal to guess. This answers a screen,
     * where the input may be hostile and under-reporting is safe, so it caps the pushes it reads and
     * the checks it makes, and treats an input with no spent output as verifying nothing.
     * getSigningKeys answers which keystores signed, where under-reporting would be a signing bug, so
     * it stays unbounded. The two should not be merged into one for that reason.
     *
     * <p>Nothing here is taken from the PSBT except the signatures themselves: the caller supplies
     * the keys, so the file cannot vouch for itself. Callers should supply keys they derive, for an
     * input whose spent output they already matched.
     *
     * <p>This is what a claim about replay protection has to be counted from. Reading a hash type
     * off a push in the witness is not enough: any 64 or 65 byte push decodes as a Schnorr signature
     * whose hash type is its own last byte, so a taproot control block with a single merkle step, an
     * uncompressed public key, or a stray push all read as signatures, and roughly half of them read
     * as opted in. Verification is the only thing that separates a signature from something shaped
     * like one.
     *
     * @param availableKeys keys the caller derived itself
     * @return the verified signatures, by the key that made each
     */
    /**
     * How many pushes an input is worth reading as signatures, and how many verifications one input may
     * ask for. A witness is a list the file chooses the length of, and every 64 or 65 byte push in it
     * reads as a signature, so both are bounds on work a hostile PSBT could otherwise demand from a
     * thread that is also drawing the screen. Real inputs are far below either.
     */
    private static final int MAX_SIGNATURES_CHECKED = 64;
    private static final int MAX_VERIFICATIONS = 256;

    public Map<ECKey, TransactionSignature> getVerifiedSignatures(Set<ECKey> availableKeys) {
        Map<ECKey, TransactionSignature> verified = new LinkedHashMap<>();

        //Without a spent output there is no amount and no script to commit to, so nothing can be hashed
        if(getNonWitnessUtxo() == null && getWitnessUtxo() == null) {
            return verified;
        }

        //Both read what the input carries, and a hostile one can make either throw: a P2SH input with no redeem script
        //and a final scriptSig holding no script leaves nothing to unwrap. This answers a screen drawing a label, so it
        //answers nothing rather than throwing, which is what the rest of it promises for anything it cannot check.
        Script signingScript;
        List<TransactionSignature> signatures;
        try {
            signingScript = getSigningScript();
            if(signingScript == null) {
                return verified;
            }

            //Read once. getSignatures parses the witness, and a caller with several keys would otherwise
            //re-parse it for each of them.
            signatures = new ArrayList<>(getSignatures());
        } catch(RuntimeException e) {
            return verified;
        }
        if(signatures.size() > MAX_SIGNATURES_CHECKED) {
            //A witness is a list of pushes, and any 64 or 65 byte push reads as a signature, so the number
            //of them is the file's to choose. Past this there is nothing left to learn: a real input does
            //not carry this many, and what is not checked is reported as unchecked rather than as absent.
            signatures = signatures.subList(0, MAX_SIGNATURES_CHECKED);
        }

        SigHash declared = getSigHash() == null ? getDefaultSigHash() : getSigHash();

        //Cached per hash type, not per pair. The digest depends on the signature's type and on the
        //transaction, never on the key being tried, and for the legacy types computing it walks the whole
        //transaction. Without this, a multisig wallet re-walked it once per key per signature, which is the
        //cost a hostile PSBT would have been choosing for a thread that is also drawing the screen.
        Map<Byte, Sha256Hash> hashes = new HashMap<>();
        int checks = 0;

        for(TransactionSignature signature : signatures) {
            Sha256Hash hash;
            try {
                hash = hashes.computeIfAbsent(signature.sighashFlags,
                        _ -> hashForSignatureType(signingScript, signature, declared));
            } catch(Exception e) {
                //A hash type this input cannot be hashed under. Nothing verifies against it.
                continue;
            }

            if(hash == null) {
                continue;
            }

            for(ECKey availableKey : availableKeys) {
                if(availableKey == null) {
                    continue;
                }
                if(++checks > MAX_VERIFICATIONS) {
                    return verified;
                }

                try {
                    if(availableKey.verify(hash, signature)) {
                        verified.put(availableKey, signature);
                        //One key made it; the rest did not, and a signature is counted once
                        break;
                    }
                } catch(Exception e) {
                    //Something shaped like a signature that is not one. That is the case this exists to
                    //exclude, so it is not an error worth reporting: it simply does not count.
                }
            }
        }

        return verified;
    }

    public Collection<TransactionSignature> verifyFinalizedSignatures() throws PSBTSignatureException {
        if(!isFinalized()) {
            throw new PSBTSignatureException("Input " + index + " is not finalized by the provided PSBT");
        }

        if(getUtxo() == null) {
            throw new PSBTSignatureException("Input " + index + " is finalized, but provides no UTXO to verify its signatures against");
        }

        //Check the script the finalized fields carry, since that is the one a copy applies. Where this input already holds its own, getSigningScript() prefers that
        //one and verifyUtxo() has matched it to the same hash at parse time, so the two cannot differ and either can supply the keys the signatures are verified against.
        Script utxoScript = getUtxo().getScript();
        if(P2SH.isScriptType(utxoScript)) {
            Script nestedRedeemScript = getFinalScriptSig() != null ? getFinalScriptSig().getFirstNestedScript() : getRedeemScript();
            if(nestedRedeemScript == null || !Arrays.equals(Utils.sha256hash160(nestedRedeemScript.getProgram()), utxoScript.getPubKeyHash())) {
                throw new PSBTSignatureException("Input " + index + " is not finalized with the redeem script its UTXO commits to, so its signatures cannot be verified");
            }
            utxoScript = nestedRedeemScript;
        }
        if(P2WSH.isScriptType(utxoScript)) {
            Script nestedWitnessScript = getFinalScriptWitness() != null ? getFinalScriptWitness().getWitnessScript() : getWitnessScript();
            if(nestedWitnessScript == null || !Arrays.equals(Sha256Hash.hash(nestedWitnessScript.getProgram()), utxoScript.getPubKeyHash())) {
                throw new PSBTSignatureException("Input " + index + " is not finalized with the witness script its UTXO commits to, so its signatures cannot be verified");
            }
        }

        Script signingScript = getSigningScript();
        if(signingScript == null) {
            throw new PSBTSignatureException("Input " + index + " is finalized, but its signing script is not known so its signatures cannot be verified");
        }

        int requiredSignatures;
        try {
            requiredSignatures = signingScript.getNumRequiredSignatures();
        } catch(NonStandardScriptException e) {
            throw new PSBTSignatureException("Input " + index + " is finalized with a nonstandard signing script that cannot be verified: " + signingScript);
        }

        Map<ECKey, TransactionSignature> signingKeys = getSigningKeys(getFinalizedCandidateKeys(signingScript));
        if(signingKeys.size() < requiredSignatures) {
            throw new PSBTSignatureException("Input " + index + " provides " + signingKeys.size() + " valid signature(s) in its finalized scriptSig or witness, but " + requiredSignatures
                    + " are required to spend it");
        }

        return signingKeys.values();
    }

    private Set<ECKey> getFinalizedCandidateKeys(Script signingScript) {
        Set<ECKey> candidateKeys = new LinkedHashSet<>(getDerivedPublicKeys().keySet());

        Script utxoScript = getUtxo().getScript();
        if(P2TR.isScriptType(utxoScript)) {
            candidateKeys.add(P2TR.getPublicKeyFromScript(utxoScript));
        } else if(MULTISIG.isScriptType(signingScript)) {
            candidateKeys.addAll(Arrays.asList(MULTISIG.getPublicKeysFromScript(signingScript)));
        } else if(P2PK.isScriptType(signingScript)) {
            candidateKeys.add(P2PK.getPublicKeyFromScript(signingScript));
        } else if(P2PKH.isScriptType(signingScript)) {
            //A single sig script commits to the hash of the spending key only, so take the candidate key from the finalized scriptSig or witness itself
            byte[] pubKeyHash = signingScript.getPubKeyHash();
            List<ScriptChunk> chunks = getFinalScriptWitness() != null ? getFinalScriptWitness().asScriptChunks() : getFinalScriptSig().getChunks();
            for(ScriptChunk chunk : chunks) {
                if(chunk.isPubKey() && Arrays.equals(pubKeyHash, Utils.sha256hash160(chunk.getPubKey().getPubKey()))) {
                    candidateKeys.add(chunk.getPubKey());
                }
            }
        }

        return candidateKeys;
    }

    public Map<ECKey, TransactionSignature> getSigningKeys(Set<ECKey> availableKeys) {
        Collection<TransactionSignature> signatures = getSignatures();
        Script signingScript = getSigningScript();

        Map<ECKey, TransactionSignature> signingKeys = new LinkedHashMap<>();
        if(signingScript != null) {
            Map<Byte, Sha256Hash> sigHashes = new HashMap<>();

            for(ECKey sigPublicKey : availableKeys) {
                for(TransactionSignature signature : signatures) {
                    Sha256Hash hash = sigHashes.computeIfAbsent(signature.sighashFlags, sigHashType -> getHashForSignature(signingScript, sigHashType));

                    //The candidate keys include the PSBT's own derivations, so one may not be a point on the curve
                    if(verifies(sigPublicKey, hash, signature)) {
                        signingKeys.put(sigPublicKey, signature);
                    }
                }
            }
        }

        return signingKeys;
    }

    public ScriptType getScriptType() {
        TransactionOutput utxo = getUtxo();
        if(utxo == null) {
            return null;
        }

        Script signingScript = utxo.getScript();

        boolean p2sh = false;
        if(P2SH.isScriptType(signingScript)) {
            p2sh = true;

            if(getRedeemScript() != null) {
                signingScript = getRedeemScript();
            } else if(getFinalScriptSig() != null) {
                signingScript = getFinalScriptSig().getFirstNestedScript();
            } else {
                return null;
            }
        }

        if(P2WPKH.isScriptType(signingScript)) {
            return p2sh ? P2SH_P2WPKH : P2WPKH;
        } else if(P2WSH.isScriptType(signingScript)) {
            return p2sh ? P2SH_P2WSH : P2WSH;
        } else if(MULTISIG.isScriptType(signingScript)) {
            return p2sh ? P2SH : MULTISIG;
        }

        return ScriptType.getType(signingScript);
    }

    public Script getSigningScript() {
        Script signingScript = getUtxo().getScript();

        if(P2SH.isScriptType(signingScript)) {
            if(getRedeemScript() != null) {
                signingScript = getRedeemScript();
            } else if(getFinalScriptSig() != null) {
                signingScript = getFinalScriptSig().getFirstNestedScript();
            } else {
                return null;
            }
        }

        if(P2WPKH.isScriptType(signingScript)) {
            signingScript = ScriptType.P2PKH.getOutputScript(signingScript.getPubKeyHash());
        } else if(P2WSH.isScriptType(signingScript)) {
            if(getWitnessScript() != null) {
                signingScript = getWitnessScript();
            } else if(getFinalScriptWitness() != null && getFinalScriptWitness().getWitnessScript() != null) {
                return getFinalScriptWitness().getWitnessScript();
            } else {
                return null;
            }
        }

        if(P2TR.isScriptType(signingScript)) {
            //For now, only support keypath spends and just return the ScriptPubKey
            //In future return the script from PSBT_IN_TAP_LEAF_SCRIPT
        }

        return signingScript;
    }

    public boolean isFinalized() {
        return getFinalScriptSig() != null || getFinalScriptWitness() != null;
    }

    public TransactionInput getInput() {
        return psbt.getTransaction().getInputs().get(index);
    }

    public TransactionOutput getUtxo() {
        //Prefer the non witness utxo, as it is the only form verified against the outpoint txid
        TransactionOutput nonWitnessUtxoOutput = getNonWitnessUtxoOutput();
        return nonWitnessUtxoOutput != null ? nonWitnessUtxoOutput : getWitnessUtxo();
    }

    int getIndex() {
        return index;
    }

    void setIndex(int index) {
        this.index = index;
    }

    public void clearNonFinalFields() {
        partialSignatures.clear();
        sigHash = null;
        redeemScript = null;
        witnessScript = null;
        porCommitment = null;
        proprietary.clear();
        tapDerivedPublicKeys.clear();
        tapKeyPathSignature = null;
        tapScriptSignatures.clear();
        silentPaymentsEcdhShares.clear();
        silentPaymentsDLEQProofs.clear();
        silentPaymentsSpendDerivations.clear();
        silentPaymentsTweak = null;
    }

    private Sha256Hash getHashForSignature(Script connectedScript, SigHash localSigHash) {
        return getHashForSignature(connectedScript, localSigHash.value);
    }

    private Sha256Hash getHashForSignature(Script connectedScript, byte sigHashType) {
        Sha256Hash hash;

        ScriptType scriptType = getScriptType();
        //The unified algorithm covers every script type, so it is selected by the opt-in bit rather than
        //by the input's kind. The kind only decides which script type byte and tail the message carries.
        //
        //Read off the byte rather than a SigHash, because upstream split this into two overloads and the
        //work moved into the one that only has the byte. Testing the bit here is what SigHash.isUnified
        //did, and it is now applied per signature, which is the point of that split: a transaction can
        //hold an opted-in signature beside a legacy one, and each has to be hashed under its own type.
        if((sigHashType & SigHash.UNIFIED_FLAG) != 0) {
            hash = getHashForUnifiedSignature(connectedScript, sigHashType, scriptType);
        } else if(scriptType == ScriptType.P2TR) {
            List<TransactionOutput> spentUtxos = psbt.getPsbtInputs().stream().map(PSBTInput::getUtxo).collect(Collectors.toList());
            hash = psbt.getTransaction().hashForTaprootSignature(spentUtxos, index, !P2TR.isScriptType(connectedScript), connectedScript, sigHashType, null);
        } else if(Arrays.asList(WITNESS_TYPES).contains(scriptType)) {
            long prevValue = getUtxo().getValue();
            hash = psbt.getTransaction().hashForWitnessSignature(index, connectedScript.getProgram(), prevValue, sigHashType);
        } else {
            hash = psbt.getTransaction().hashForLegacySignature(index, connectedScript.getProgram(), sigHashType);
        }

        return hash;
    }

    private Sha256Hash getHashForUnifiedSignature(Script connectedScript, byte sigHashType, ScriptType scriptType) {
        //Every spent output is committed to, not just this input's, which is what closes CVE-2020-14199.
        //PSBT already carries them per input.
        List<TransactionOutput> spentUtxos = psbt.getPsbtInputs().stream().map(PSBTInput::getUtxo).collect(Collectors.toList());

        UnifiedScriptType unifiedScriptType;
        byte[] scriptCode = null;
        byte[] tapLeafHash = null;
        if(scriptType == ScriptType.P2TR) {
            if(P2TR.isScriptType(connectedScript)) {
                unifiedScriptType = UnifiedScriptType.TAPROOT;
            } else {
                unifiedScriptType = UnifiedScriptType.TAPSCRIPT;
                tapLeafHash = getTapLeafHash(connectedScript);
            }
        } else if(Arrays.asList(WITNESS_TYPES).contains(scriptType)) {
            unifiedScriptType = UnifiedScriptType.WITNESS_V0;
            scriptCode = connectedScript.getProgram();
        } else {
            unifiedScriptType = UnifiedScriptType.BARE;
            scriptCode = connectedScript.getProgram();
        }

        return psbt.getTransaction().hashForUnifiedSignature(spentUtxos, index, unifiedScriptType, scriptCode, sigHashType, null, tapLeafHash, null);
    }

    private byte[] getTapLeafHash(Script leafScript) {
        byte[] program = leafScript.getProgram();
        ByteArrayOutputStream leafStream = new ByteArrayOutputStream();
        leafStream.write(Transaction.LEAF_VERSION_TAPSCRIPT);
        leafStream.writeBytes(new VarInt(program.length).encode());
        leafStream.writeBytes(program);

        return Utils.taggedHash("TapLeaf", leafStream.toByteArray());
    }


    /**
     * Whether a signature on this input carries a hash type it was asked for.
     *
     * The opt-in bit is the one thing a signer may differ on, because it is the one thing this wallet varies per signer:
     * one that cannot opt in is handed the base type of what the input declares. For taproot, DEFAULT and ALL sign the
     * same outputs, and a signer handed one commonly answers with the other. Anything else, a different output type or
     * Anyone Can Pay where neither was declared, was not asked for by anyone. After Shrike's 3061687.
     */
    private boolean isRequestedType(SigHash declared, byte sigHashType) {
        return baseOf(declared.value) == baseOf(sigHashType);
    }

    private byte baseOf(byte sigHashType) {
        //Only a true DEFAULT reads as ALL. 0x20, DEFAULT with the opt-in bit, is a type the unified rules reserve, and
        //read as ALL here it would pass the bound and fail at broadcast
        if(isTaproot() && sigHashType == SigHash.DEFAULT.value) {
            return SigHash.ALL.value;
        }
        return (byte)(sigHashType & ~SigHash.UNIFIED_FLAG);
    }

    /**
     * A key in a PSBT is not validated at parse, so one that is not a point on the curve is only found out when it is
     * used, by an unchecked exception. That is a signature that does not verify, and is reported as one rather than
     * thrown past a caller that only expects a signature error.
     */
    private static boolean verifies(ECKey key, Sha256Hash hash, TransactionSignature signature) {
        try {
            return hash != null && key.verify(hash, signature);
        } catch(RuntimeException e) {
            return false;
        }
    }

    /**
     * The message a signature on this input commits to, or a signature error saying why it cannot be built. A taproot or
     * opted-in message commits to every spent output, so another input missing its UTXO leaves this one uncheckable,
     * which escaped as an IllegalArgumentException past callers that only expect a signature error.
     */
    private Sha256Hash requireHash(Script signingScript, TransactionSignature signature, SigHash declared) throws PSBTSignatureException {
        try {
            return hashForSignatureType(signingScript, signature, declared);
        } catch(IllegalArgumentException e) {
            throw new PSBTSignatureException("Input " + index + " cannot be verified: " + e.getMessage());
        }
    }

    private void requireRequestedType(SigHash declared, byte sigHashType) throws PSBTSignatureException {
        if(!isRequestedType(declared, sigHashType)) {
            throw new PSBTSignatureException("Input " + index + " carries a signature with hash type 0x"
                    + Integer.toHexString(Byte.toUnsignedInt(sigHashType)) + ", which is not the " + declared + " this input asks for");
        }
    }

    /**
     * The message a given signature commits to, read from the signature's own hash type byte.
     *
     * Falls back to the type the input declares when that byte is one this enum does not model. Consensus
     * accepts any byte for bare, P2SH and segwit v0, so such a signature is not necessarily malformed, and
     * guessing a type for it here would check it against a message nobody signed. Declining to check is not
     * an option either: this returns a hash, and throwing out of a verification would refuse the whole PSBT
     * over one signature. Falling back leaves that case exactly as it behaved before the opt-in existed.
     */
    private Sha256Hash hashForSignatureType(Script connectedScript, TransactionSignature signature, SigHash declared) {
        SigHash sigHash;
        try {
            sigHash = SigHash.fromByte(signature.sighashFlags);
        } catch(IllegalArgumentException e) {
            sigHash = declared;
        }

        return getHashForSignature(connectedScript, sigHash);
    }

}
