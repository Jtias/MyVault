import { isDraftDirty, snapshotOfDraft } from "../src/draft-dirty";
let passed=0, failed=0;
const check=(name:string,cond:boolean)=>{ if(cond){passed++;}else{failed++;console.error("FAIL",name);} };
const blank={kind:"note",id:"1",title:"",body:"",doc:null,body_text:"",tags:[],attachment_ids:[],created_at:1,updated_at:1};
const normalized={...blank,doc:{type:"doc",content:[{type:"paragraph",attrs:{textAlign:null}}]},body_text:""};
check("blank new + normalized empty clean",!isDraftDirty(normalized,snapshotOfDraft(blank)));
const legacy={...blank,title:"T",body:"hello\nworld\n\nnext",body_text:"hello\nworld\n\nnext"};
const legacyDoc={...legacy,body:"",body_text:"hello\nworld\n\nnext",doc:{type:"doc",content:[
 {content:[{text:"hello",type:"text"},{type:"hardBreak"},{text:"world",type:"text"}],attrs:{textAlign:null},type:"paragraph"},
 {type:"paragraph",attrs:{textAlign:null},content:[{type:"text",text:"next"}]},
 {type:"paragraph",attrs:{textAlign:null}}]}};
check("legacy round-trip clean",!isDraftDirty(legacyDoc,snapshotOfDraft(legacy)));
const typed={...legacyDoc,doc:{type:"doc",content:[{type:"paragraph",content:[{type:"text",text:"hello!"}]}]}};
check("real edit dirty",isDraftDirty(typed,snapshotOfDraft(legacy)));
check("type-and-delete clean",!isDraftDirty(legacyDoc,snapshotOfDraft(legacy)));
const secret={kind:"secret",id:"2",title:"S",username:"u",password:"p",website:"",notes:"",notes_doc:null,notes_text:"",tags:[],attachment_ids:[],created_at:1,updated_at:1};
check("secret normalized empty clean",!isDraftDirty({...secret,notes_doc:{type:"doc",content:[{type:"paragraph",attrs:{textAlign:null}}]}},snapshotOfDraft(secret)));
check("secret password edit dirty",isDraftDirty({...secret,password:"q"},snapshotOfDraft(secret)));
console.log(`draft-dirty tests: ${passed} passed, ${failed} failed`);
if(failed) process.exit(1);
